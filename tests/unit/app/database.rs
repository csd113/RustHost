//! A database that another program has locked, for example a tool of the
//! operator. The end-to-end tests cover statements that run too long.

use std::time::{Duration, Instant};

use rusqlite::Connection;
use tokio::time::sleep;
use tokio_util::sync::CancellationToken;

use super::{Database, file, open_writer};
use crate::{
    plugins::failure::{Result, code},
    test_support::TestSite,
};

type TestResult = std::result::Result<(), Box<dyn std::error::Error>>;

async fn add_mark(database: &Database, cancel: &CancellationToken) -> Result<u64> {
    database
        .write(cancel, |link| {
            link.in_transaction(|link| link.execute("INSERT INTO marks VALUES (1)", Vec::new()))
        })
        .await
}

/// Cancels a write and a transaction while they wait for the writer lock.
/// Detects one that keeps waiting, one that writes later, and a cancellation
/// that reaches the next write. The separate check before `COMMIT`, after the
/// statements have run, is not reached.
#[tokio::test]
async fn a_cancelled_write_stops_waiting_for_the_lock() -> TestResult {
    let site = TestSite::new()?;
    let writer = open_writer(site.data_dir(), 1024 * 1024).map_err(|error| error.message)?;
    writer
        .connection
        .execute_batch("CREATE TABLE marks (number INTEGER)")?;
    let database = Database::start(site.data_dir(), writer).map_err(|error| error.message)?;
    let other = Connection::open(file(site.data_dir()))?;
    other.execute_batch("BEGIN IMMEDIATE")?;

    for is_transaction in [false, true] {
        let cancel = CancellationToken::new();
        let start = Instant::now();
        let write = async {
            if is_transaction {
                database.begin(&cancel).await.map(drop)
            } else {
                add_mark(&database, &cancel).await.map(drop)
            }
        };
        let expire = async {
            sleep(Duration::from_millis(200)).await;
            cancel.cancel();
        };
        let (result, ()) = tokio::join!(write, expire);
        let code = result.err().map(|error| error.code);
        assert_eq!(code.as_deref(), Some(code::CANCELLED), "{is_transaction}");
        assert!(start.elapsed() < Duration::from_secs(2), "{is_transaction}");
    }

    other.execute_batch("COMMIT")?;
    let added = add_mark(&database, &CancellationToken::new()).await;
    assert_eq!(added.map_err(|error| error.message)?, 1);
    let marks: u32 = other.query_row("SELECT count(*) FROM marks", (), |row| row.get(0))?;
    assert_eq!(marks, 1);
    drop(other);
    database.close();
    Ok(())
}
