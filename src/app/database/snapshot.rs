//! The copy of a database that undoes a failed activation. The database must
//! be closed.

use std::{
    fs, io,
    path::{Path, PathBuf},
};

use super::{FILE, file};
use crate::storage::files;

const UNFINISHED: &str = "database.unfinished";

/// The files `SQLite` keeps next to a database.
fn companions(database: &Path) -> [PathBuf; 2] {
    ["-wal", "-shm"].map(|suffix| {
        let mut name = database.as_os_str().to_owned();
        name.push(suffix);
        name.into()
    })
}

/// Copy the database of `folder` into `rollback`. Only a complete copy gets its
/// final name.
pub fn take(folder: &Path, rollback: &Path) -> io::Result<()> {
    let (unfinished, copy) = (rollback.join(UNFINISHED), rollback.join(FILE));
    files::remove(&unfinished)?;
    let [log, _] = companions(&file(folder));
    if fs::metadata(&log).is_ok_and(|metadata| metadata.len() > 0) {
        return Err(io::Error::other("the database was not closed cleanly"));
    }
    files::copy_private(&file(folder), &unfinished)?;
    fs::rename(&unfinished, &copy)?;
    #[cfg(unix)]
    files::sync_parent(&copy)?;
    Ok(())
}

/// Bring back the state from before. This can be repeated if it is interrupted.
pub fn restore(folder: &Path, rollback: &Path, had_database: bool) -> io::Result<()> {
    let (database, copy) = (file(folder), rollback.join(FILE));
    let has_copy = copy.try_exists()?;
    if had_database && !has_copy {
        // The copy was never finished, so nothing was changed.
        return Ok(());
    }
    for path in companions(&database) {
        files::remove(&path)?;
    }
    files::remove(&database)?;
    if had_database {
        // The copy stays until the journal is gone, so this can start again.
        let unfinished = folder.join(UNFINISHED);
        files::remove(&unfinished)?;
        files::copy_private(&copy, &unfinished)?;
        fs::rename(&unfinished, &database)?;
        #[cfg(unix)]
        files::sync_parent(&database)?;
    }
    Ok(())
}
