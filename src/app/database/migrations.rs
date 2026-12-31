//! SQL files with which an application's author changes the application's own
//! tables.

use std::time::{Duration, Instant};

use rusthost_package::app::Migration;

use super::{Link, schema};

/// The migrations that were not applied yet.
///
/// # Errors
/// Fails if an applied one was changed or is missing. Nothing is changed.
pub fn pending<'a>(link: &Link, shipped: &'a [Migration]) -> Result<&'a [Migration], String> {
    let applied = applied(link).map_err(|error| error.to_string())?;
    for (index, (number, sha256)) in applied.iter().enumerate() {
        match shipped.get(index) {
            Some(migration) if migration.number == *number && migration.sha256 == *sha256 => {}
            Some(migration) => {
                return Err(format!(
                    "migrations/{} was changed after it was applied. Restore the original file and put the changes in a new migration",
                    migration.file
                ));
            }
            None => {
                return Err(format!(
                    "the database already includes migration {number}, which is missing from this version"
                ));
            }
        }
    }
    Ok(shipped.get(applied.len()..).unwrap_or_default())
}

fn applied(link: &Link) -> rusqlite::Result<Vec<(u32, String)>> {
    let mut statement = link
        .connection
        .prepare("SELECT number, sha256 FROM _rusthost_migrations ORDER BY number")?;
    let rows = statement.query_map((), |row| Ok((row.get(0)?, row.get(1)?)))?;
    rows.collect()
}

/// Apply all of them, or none.
///
/// # Errors
/// Names the file that failed.
pub fn apply(link: &mut Link, migrations: &[Migration]) -> Result<(), String> {
    // Migrations are application code too. Bound runaway SQL even when no
    // request cancellation token is attached to this startup connection.
    let start = Instant::now();
    let limit = Duration::from_mins(1);
    link.connection
        .progress_handler(
            super::CHECK_INTERVAL,
            Some(move || start.elapsed() >= limit),
        )
        .map_err(|error| error.to_string())?;
    let result = transaction(link, migrations);
    let watched = link.watched.clone();
    link.connection
        .progress_handler(super::CHECK_INTERVAL, Some(move || watched.is_cancelled()))
        .map_err(|error| error.to_string())?;
    if result.is_err() && start.elapsed() >= limit {
        return Err("application migrations exceeded the one-minute SQL limit".to_owned());
    }
    result
}

fn transaction(link: &Link, migrations: &[Migration]) -> Result<(), String> {
    link.connection
        .execute_batch("BEGIN IMMEDIATE")
        .map_err(|error| error.to_string())?;
    let result = migrations.iter().try_for_each(|migration| {
        let failed = |error: String| format!("migrations/{}: {error}", migration.file);
        link.guard.enter();
        let result = link.connection.execute_batch(&migration.sql);
        link.guard.leave();
        result.map_err(|error| failed(error.to_string()))?;
        if link.connection.is_autocommit() {
            return Err(failed("it ended the transaction".to_owned()));
        }
        schema::check_schema(&link.connection).map_err(failed)?;
        link.connection
            .execute(
                "INSERT INTO _rusthost_migrations (number, file, sha256) VALUES (?1, ?2, ?3)",
                (migration.number, &migration.file, &migration.sha256),
            )
            .map(drop)
            .map_err(|error| failed(error.to_string()))
    });
    let result = result.and_then(|()| {
        link.connection
            .execute_batch("COMMIT")
            .map_err(|error| format!("the migrations could not be committed: {error}"))
    });
    if result.is_err() {
        link.roll_back();
    }
    result
}
