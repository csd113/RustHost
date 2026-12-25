//! Publication of small application-owned files in a trusted directory.
//!
//! A stable OS lock serializes writers (including other processes). The fixed
//! staging name is reclaimed only under that lock, including after a crash.
//! Publication never truncates the live file. A post-publication sync error is
//! reported as an error, but the visible file may already be the new generation.
use std::{
    fs::{File, OpenOptions},
    io::{self, Read as _, Write as _},
    path::{Path, PathBuf},
};

pub struct Directory {
    path: PathBuf,
    _lock: File,
}

impl Directory {
    pub fn open(path: &Path) -> io::Result<Self> {
        create_dir_all(path)?;
        #[cfg(unix)]
        for ancestor in path.ancestors().filter(|p| !p.as_os_str().is_empty()) {
            sync_dir(ancestor)?;
        }
        let lock_path = path.join(".rusthost-persist.lock");
        reject_special(&lock_path)?;
        let lock = private_options()
            .create(true)
            .truncate(false)
            .open(lock_path)?;
        // Fail promptly on contention; callers can retry without blocking shutdown.
        lock.try_lock().map_err(io::Error::other)?;
        let dir = Self {
            path: path.to_owned(),
            _lock: lock,
        };
        dir.clean_stage()?;
        Ok(dir)
    }

    fn clean_stage(&self) -> io::Result<()> {
        match std::fs::remove_file(self.path.join(".rusthost-persist.tmp")) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(e),
        }
    }

    pub fn write(&self, name: impl AsRef<std::ffi::OsStr>, contents: &[u8]) -> io::Result<()> {
        let name = name.as_ref();
        if name == ".rusthost-persist.lock"
            || name == ".rusthost-persist.tmp"
            || Path::new(name).components().count() != 1
            || !matches!(
                Path::new(name).components().next(),
                Some(std::path::Component::Normal(_))
            )
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid persistent filename",
            ));
        }
        let target = self.path.join(name);
        let temporary = self.path.join(".rusthost-persist.tmp");
        let result = (|| {
            reject_special(&target)?;
            let mut file = private_options().create_new(true).open(&temporary)?;
            file.write_all(contents)?;
            file.sync_all()?;
            drop(file);
            std::fs::rename(&temporary, &target)?;
            #[cfg(unix)]
            sync_dir(&self.path)?;
            Ok(())
        })();
        let cleanup = self.clean_stage();
        result.and(cleanup)
    }
}

fn private_options() -> OpenOptions {
    let mut options = OpenOptions::new();
    options.read(true).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        options
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    options
}

fn reject_special(path: &Path) -> io::Result<()> {
    match std::fs::symlink_metadata(path) {
        Ok(metadata) if metadata.is_file() => Ok(()),
        Ok(_) => Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "persistent path is not a regular file",
        )),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e),
    }
}

pub fn read_bounded(path: &Path, limit: u64) -> io::Result<Vec<u8>> {
    reject_special(path)?;
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    let file = options.open(path)?;
    if !file.metadata()?.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "persistent path is not a regular file",
        ));
    }
    let mut bytes = Vec::new();
    file.take(limit.saturating_add(1)).read_to_end(&mut bytes)?;
    if u64::try_from(bytes.len()).map_err(io::Error::other)? > limit {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "persistent file exceeds size limit",
        ));
    }
    Ok(bytes)
}

pub fn create_dir_all(path: &Path) -> io::Result<()> {
    if path.as_os_str().is_empty() || path.is_dir() {
        return Ok(());
    }
    if let Some(parent) = path.parent() {
        create_dir_all(parent)?;
    }
    match std::fs::create_dir(path) {
        Ok(()) => {}
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists && path.is_dir() => {}
        Err(e) => return Err(e),
    }
    #[cfg(unix)]
    {
        sync_dir(path)?;
        sync_dir(
            path.parent()
                .filter(|p| !p.as_os_str().is_empty())
                .unwrap_or_else(|| Path::new(".")),
        )?;
    }
    Ok(())
}

/// Copy a folder with everything in it to `to`, which must not exist, and flush
/// the copy.
///
/// # Errors
/// Refuses links and special files, which a copy cannot stand for.
pub fn copy_dir(from: &Path, to: &Path) -> io::Result<()> {
    std::fs::create_dir(to)?;
    for entry in std::fs::read_dir(from)? {
        let entry = entry?;
        let (kind, target) = (entry.file_type()?, to.join(entry.file_name()));
        if kind.is_dir() {
            copy_dir(&entry.path(), &target)?;
        } else if kind.is_file() {
            let mut source = File::open(entry.path())?;
            let mut copy = private_options().create_new(true).open(&target)?;
            io::copy(&mut source, &mut copy)?;
            copy.sync_all()?;
            std::fs::set_permissions(&target, source.metadata()?.permissions())?;
        } else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("{} is not a regular file", entry.path().display()),
            ));
        }
    }
    std::fs::set_permissions(to, std::fs::metadata(from)?.permissions())?;
    #[cfg(unix)]
    sync_dir(to)?;
    Ok(())
}

/// Create an empty private file, unless there is a regular file already.
pub fn create_private(path: &Path) -> io::Result<()> {
    reject_special(path)?;
    private_options()
        .create(true)
        .truncate(false)
        .open(path)
        .map(drop)
}

/// Create a private file that does not exist yet.
pub fn create_new_private(path: &Path) -> io::Result<File> {
    private_options().create_new(true).open(path)
}

/// Copy one file to the new private file `to`, and flush it.
pub fn copy_private(from: &Path, to: &Path) -> io::Result<()> {
    let mut source = File::open(from)?;
    let mut copy = create_new_private(to)?;
    io::copy(&mut source, &mut copy)?;
    copy.sync_all()
}

/// Delete a file, if it is there, and flush its folder.
pub fn remove(path: &Path) -> io::Result<()> {
    match std::fs::remove_file(path) {
        Ok(()) => {}
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(error),
    }
    sync_parent(path)
}

/// Make a rename or a deletion in the folder of `path` durable.
pub fn sync_parent(path: &Path) -> io::Result<()> {
    #[cfg(unix)]
    if let Some(parent) = path.parent() {
        sync_dir(parent)?;
    }
    #[cfg(not(unix))]
    let _ = path;
    Ok(())
}

// std has no portable directory flush on Windows. File contents are synced;
// power-loss durability of the rename needs platform-specific validation.
#[cfg(unix)]
fn sync_dir(path: &Path) -> io::Result<()> {
    File::open(path)?.sync_all()
}

/// Create `path` with complete contents, or leave an existing file alone.
///
/// This is for operator-visible directories, so it leaves no lock file behind:
/// the staging name is unique to this process, and linking never replaces.
pub fn publish_new(path: &Path, contents: &[u8]) -> io::Result<()> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    create_dir_all(parent)?;
    let staged = parent.join(format!(".rusthost-new-{}.tmp", std::process::id()));
    let discard = || match std::fs::remove_file(&staged) {
        Err(e) if e.kind() != io::ErrorKind::NotFound => Err(e),
        _ => Ok(()),
    };
    // A crashed run may have left this name behind: process IDs are reused.
    discard()?;
    let published = (|| {
        let mut file = private_options().create_new(true).open(&staged)?;
        file.write_all(contents)?;
        file.sync_all()?;
        match std::fs::hard_link(&staged, path) {
            Err(e) if e.kind() != io::ErrorKind::AlreadyExists => Err(e),
            _ => Ok(()),
        }
    })();
    // Clean up even when publishing failed.
    let discarded = discard();
    published.and(discarded)?;
    #[cfg(unix)]
    sync_dir(parent)?;
    Ok(())
}

#[cfg(test)]
#[path = "../../tests/unit/storage/files.rs"]
mod tests;
