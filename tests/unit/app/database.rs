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

/// A failed terminal write rolls its follow-up back too. Force just that
/// write to fail and verify that the fallback saves exactly one task with
/// the failure. Ordinary restart tests only see successful writes.
#[test]
fn a_failed_job_record_keeps_its_follow_up() -> TestResult {
    let site = TestSite::new()?;
    let mut link = open_writer(site.data_dir(), 1024 * 1024).map_err(|error| error.message)?;
    link.connection.execute_batch(
        "INSERT INTO _rusthost_jobs (id, name, is_task, scheduled, args, inputs, next, state, outputs, created)
         VALUES ('copy', 'thing.copy', 0, 0, '{}', '[]', 'done', 'running', '[]', unixepoch());
         CREATE TEMP TRIGGER refuse_first BEFORE UPDATE ON _rusthost_jobs
         WHEN NEW.error LIKE '%host-restarted%' BEGIN SELECT RAISE(ABORT, 'no room for result'); END;",
    )?;
    let recover = |link: &mut super::Link| crate::app::jobs::recover(link).map_err(|e| e.message);
    let tasks = recover(&mut link)?;
    let [(id, task)] = tasks.as_slice() else {
        return Err("expected exactly one follow-up".into());
    };
    assert!(task.is_task);
    assert_eq!(task.name, "done");
    assert_eq!(task.args, r#"{"job":"copy"}"#);
    let state: String = link.connection.query_row(
        "SELECT state FROM _rusthost_jobs WHERE id = 'copy' AND finished IS NOT NULL",
        (),
        |row| row.get(0),
    )?;
    assert_eq!(state, "failed");
    drop(link);
    let mut link = open_writer(site.data_dir(), 1024 * 1024).map_err(|error| error.message)?;
    let again = recover(&mut link)?;
    assert!(matches!(again.as_slice(), [(same, _)] if same == id));
    Ok(())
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

/// Guest lookup tests cannot manufacture restored tombstones. One bad row or
/// destination must preserve even the first valid file, before any cleanup.
#[tokio::test]
async fn restored_file_deletions_are_preflighted_as_one_batch() -> TestResult {
    use crate::app::files::FileStore;
    use std::fs;
    let site = TestSite::new()?;
    let data = site.data_dir();
    let max = 1024 * 1024;
    let open = || open_writer(data, max).map_err(|error| error.message);
    let writer = open()?;
    let files = data.join("files");
    let incoming = files.join("incoming");
    fs::create_dir_all(&incoming)?;
    let first = "f_00112233445566778899aabbccddeeff";
    let last = "f_ffeeddccbbaa99887766554433221100";
    let keep = "f_1234567890abcdef1234567890abcdef";
    let add = |id: &str, deleted: bool| {
        writer.connection.execute(
            "INSERT INTO _rusthost_files VALUES (?1, 4, 'text/plain', 1, ?2)",
            (id, deleted),
        )
    };
    add(first, true)?;
    add(keep, false)?;
    fs::write(files.join(first), "gone")?;
    fs::write(incoming.join(keep), "keep")?;
    fs::write(data.join("sentinel"), "safe")?;
    let refused = || -> TestResult {
        assert!(FileStore::open(data, &writer, max).is_err());
        assert_eq!(fs::read(files.join(first))?, b"gone");
        assert_eq!(fs::read(incoming.join(keep))?, b"keep");
        assert_eq!(fs::read(data.join("sentinel"))?, b"safe");
        let count: i64 =
            writer
                .connection
                .query_row("SELECT count(*) FROM _rusthost_files", (), |row| row.get(0))?;
        assert_eq!(count, 3);
        Ok(())
    };
    for id in [
        "../sentinel",
        "f_",
        "f_0123456789012345678901234567890A",
        "f_0000000000000000000000000000000g",
    ] {
        add(id, true)?;
        refused()?;
        writer
            .connection
            .execute("DELETE FROM _rusthost_files WHERE id = ?1", [id])?;
    }
    add(last, true)?;
    fs::create_dir(files.join(last))?;
    refused()?;
    fs::remove_dir(files.join(last))?;
    fs::write(incoming.join(last), "gone")?;
    fs::write(incoming.join("other"), "user")?;
    refused()?;
    fs::remove_file(incoming.join("other"))?;
    #[cfg(unix)]
    {
        fs::rename(&incoming, files.join("moved"))?;
        std::os::unix::fs::symlink("moved", &incoming)?;
        refused()?;
        fs::remove_file(&incoming)?;
        fs::rename(files.join("moved"), &incoming)?;
    }
    drop(writer);
    let reopen =
        |link: &super::Link| FileStore::open(data, link, max).map_err(|error| error.message);
    for _ in 0..2 {
        let writer = open()?;
        let store = reopen(&writer)?;
        assert!(!files.join(first).exists() && !incoming.join(last).exists());
        assert!(store.locate("../sentinel").is_err());
        assert_eq!(fs::read(store.locate(keep)?)?, b"keep");
        let count: i64 =
            writer
                .connection
                .query_row("SELECT count(*) FROM _rusthost_files", (), |row| row.get(0))?;
        assert_eq!(count, 1);
    }
    let writer = open()?;
    let store = reopen(&writer)?;
    let db = Database::start(data, writer).map_err(|error| error.message)?;
    store
        .delete(&db, &CancellationToken::new(), keep)
        .await
        .map_err(|error| error.message)?;
    db.close();
    assert!(!files.join(keep).exists());
    assert_eq!(fs::read(data.join("sentinel"))?, b"safe");
    Ok(())
}
