//! The copy of a database that undoes a failed activation. The database must
//! be closed.

use std::{
    fs, io,
    path::{Path, PathBuf},
};

use rusthost_package::container::sums::Hashing;

use super::{FILE, file};
use crate::{app::record::DatabaseStep, platform::storage::files};

const UNFINISHED: &str = "database.unfinished";

pub fn is_snapshot(name: &str) -> bool {
    matches!(name, FILE | UNFINISHED)
}

/// The files `SQLite` keeps next to a database.
fn companions(database: &Path) -> [PathBuf; 3] {
    ["-wal", "-shm", "-journal"].map(|suffix| {
        let mut name = database.as_os_str().to_owned();
        name.push(suffix);
        name.into()
    })
}

/// SQLite can keep the whole migration in the WAL while the main file
/// still has its old digest. Never treat that as an untouched original.
fn closed(database: &Path) -> io::Result<bool> {
    let [log, _, journal] = companions(database);
    Ok(!journal.try_exists()? && (!log.try_exists()? || fs::metadata(log)?.len() == 0))
}

fn digest(path: &Path) -> io::Result<String> {
    let (mut source, _) = files::open_regular(path, true)?;
    let mut hash = Hashing::new(io::sink());
    io::copy(&mut source, &mut hash)?;
    Ok(hash.finish().1)
}

pub fn migration(folder: &Path) -> io::Result<DatabaseStep> {
    let database = file(folder);
    if !closed(&database)? {
        return Err(io::Error::other("the database was not closed cleanly"));
    }
    digest(&database).map(DatabaseStep::Migrate)
}

/// Copy the database of `folder` into `rollback`. Only a complete copy gets its
/// final name.
pub fn take(folder: &Path, rollback: &Path, expected: &str) -> io::Result<()> {
    let (unfinished, copy) = (rollback.join(UNFINISHED), rollback.join(FILE));
    if copy.try_exists()? || !closed(&file(folder))? {
        return Err(io::Error::other("the database was not closed cleanly"));
    }
    let mut target = Hashing::new(files::create_new_private(&unfinished)?);
    let (mut source, _) = files::open_regular(&file(folder), true)?;
    io::copy(&mut source, &mut target)?;
    let (target, digest, _) = target.finish();
    target.sync_all()?;
    drop(target);
    if digest != expected {
        return Err(io::Error::other(
            "the database changed while preparing the migration",
        ));
    }
    fs::rename(&unfinished, &copy)?;
    #[cfg(unix)]
    files::sync_parent(&copy)?;
    Ok(())
}

/// No deletion until all destinations, companions and the source of a
/// possible restore have been checked. A copy is only made for an existing DB.
pub fn preflight(
    folder: &Path,
    rollback: &Path,
    step: Option<&DatabaseStep>,
    swap_started: bool,
    committed: bool,
) -> io::Result<()> {
    let database = file(folder);
    let copy = rollback.join(FILE);
    for path in companions(&database).into_iter().chain([
        database.clone(),
        copy.clone(),
        folder.join(UNFINISHED),
        rollback.join(UNFINISHED),
    ]) {
        files::check_private_file(&path)?;
    }
    let has_copy = copy.try_exists()?;
    if let Some(DatabaseStep::Migrate(expected)) = step {
        if has_copy && rollback.join(UNFINISHED).try_exists()? {
            return Err(io::Error::other("ambiguous rollback database"));
        }
        // A crash during the initial copy is safe only while the original
        // database is still intact. A committed migration finished its copy.
        // After publication this copy can never be restored. Still check
        // its presence and type before cleanup, without reading it in full.
        let original = if has_copy { &copy } else { &database };
        if (!has_copy && (committed || swap_started || !closed(&database)?))
            || (!committed && digest(original)? != *expected)
        {
            return Err(io::Error::other(
                "the rollback database is missing or has changed",
            ));
        }
    } else if has_copy {
        return Err(io::Error::other("unexpected rollback database"));
    }
    Ok(())
}

/// Bring back the state from before. This can be repeated if it is interrupted.
pub fn restore(folder: &Path, rollback: &Path, step: &DatabaseStep) -> io::Result<()> {
    let had_database = matches!(step, DatabaseStep::Migrate(_));
    let (database, copy) = (file(folder), rollback.join(FILE));
    let has_copy = copy.try_exists()?;
    if had_database && !has_copy {
        // The copy was never finished, so nothing was changed.
        return Ok(());
    }
    // Prepare a complete replacement before disturbing the current database.
    let unfinished = folder.join(UNFINISHED);
    if had_database {
        files::remove(&unfinished)?;
        files::copy_private(&copy, &unfinished)?;
    }
    for path in companions(&database) {
        files::remove(&path)?;
    }
    if had_database {
        fs::rename(&unfinished, &database)?;
        #[cfg(unix)]
        files::sync_parent(&database)?;
    } else {
        files::remove(&database)?;
    }
    Ok(())
}
