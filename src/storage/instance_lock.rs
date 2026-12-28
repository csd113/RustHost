//! One process at a time per data directory.

use std::{
    fs::{File, OpenOptions, TryLockError},
    io,
    path::Path,
};

use super::{files, layout};

/// Released when dropped, and by the operating system after a crash.
pub struct InstanceLock {
    _file: File,
}

/// Lock `data_dir`, or return `None` while another process has it.
///
/// # Errors
/// Fails if the lock file cannot be created or locked.
pub fn acquire(data_dir: &Path) -> io::Result<Option<InstanceLock>> {
    files::check_dir(&layout::runtime_root(data_dir))?;
    files::create_dir_all(&layout::runtime_root(data_dir))?;
    files::check_private_file(&layout::instance_lock(data_dir))?;
    let file = OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .open(layout::instance_lock(data_dir))?;
    match file.try_lock() {
        Ok(()) => Ok(Some(InstanceLock { _file: file })),
        Err(TryLockError::WouldBlock) => Ok(None),
        Err(TryLockError::Error(error)) => Err(error),
    }
}
