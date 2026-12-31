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

/// A rename keeps this identity. A restored or unrelated folder at the same
/// path is not evidence that a pending move or deletion should continue.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct DirectoryId(String);

impl DirectoryId {
    pub fn read(path: &Path) -> io::Result<Self> {
        #[cfg(unix)]
        let (metadata, volume, index) = {
            use std::os::unix::fs::MetadataExt as _;
            let metadata = path.symlink_metadata()?;
            let (volume, index) = (metadata.dev(), metadata.ino());
            (metadata, volume, index)
        };
        #[cfg(windows)]
        let (metadata, volume, index) = {
            use std::os::windows::fs::OpenOptionsExt as _;
            let file = File::options()
                .read(true)
                // BACKUP_SEMANTICS for directories, OPEN_REPARSE_POINT for links.
                .custom_flags(0x0200_0000 | 0x0020_0000)
                .open(path)?;
            let info = winapi_util::file::information(&file)?;
            (
                file.metadata()?,
                info.volume_serial_number(),
                info.file_index(),
            )
        };
        if is_link(&metadata) || !metadata.is_dir() {
            return Err(io::Error::other("a plain directory is required"));
        }
        Ok(Self(format!("{volume:016x}{index:016x}")))
    }

    pub fn verify(&self, path: &Path) -> io::Result<()> {
        if Self::read(path)? != *self {
            return Err(io::Error::other("the directory has been replaced"));
        }
        Ok(())
    }
}

pub struct Directory {
    path: PathBuf,
    _lock: File,
}

impl Directory {
    pub fn open(path: &Path) -> io::Result<Self> {
        check_dir(path)?;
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
        self.write_guarded(name, contents, || Ok(()))?
    }

    /// Stage and sync before acquiring the guard. Hold it only across the
    /// atomic rename. A rejected commit is distinct from a storage failure.
    pub(crate) fn write_guarded<G, E>(
        &self,
        name: impl AsRef<std::ffi::OsStr>,
        contents: &[u8],
        check: impl FnOnce() -> Result<G, E>,
    ) -> io::Result<Result<(), E>> {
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
        let result: io::Result<_> = (|| {
            reject_special(&target)?;
            let mut file = private_options().create_new(true).open(&temporary)?;
            file.write_all(contents)?;
            file.sync_all()?;
            drop(file);
            let guard = match check() {
                Ok(guard) => guard,
                Err(error) => return Ok(Err(error)),
            };
            std::fs::rename(&temporary, &target)?;
            drop(guard);
            #[cfg(unix)]
            sync_dir(&self.path)?;
            Ok(Ok(()))
        })();
        let cleanup = self.clean_stage();
        let outcome = result?;
        cleanup?;
        Ok(outcome)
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

/// Never follow links or Windows junctions in managed directories.
pub fn is_link(metadata: &std::fs::Metadata) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt as _;
        // FILE_ATTRIBUTE_REPARSE_POINT includes directory junctions.
        metadata.file_attributes() & 0x400 != 0
    }
    #[cfg(not(windows))]
    metadata.file_type().is_symlink()
}

/// Return false only for an absent path. Broken links are present and invalid.
pub fn check_dir(path: &Path) -> io::Result<bool> {
    match path.symlink_metadata() {
        Ok(metadata) if metadata.is_dir() && !is_link(&metadata) => Ok(true),
        Ok(_) => Err(io::Error::other(format!(
            "{} is not a plain directory",
            path.display()
        ))),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(error),
    }
}

/// Check a managed directory and each private parent below the data root.
/// The data root itself may be an operator-provided alias.
pub fn check_dirs(path: &Path, levels: usize) -> io::Result<()> {
    for dir in path.ancestors().take(levels) {
        check_dir(dir)?;
    }
    Ok(())
}

fn require_single_link(count: u64) -> io::Result<()> {
    if count != 1 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "file has other names",
        ));
    }
    Ok(())
}

/// Check the handle that will supply the bytes. A second name in the managed
/// site could otherwise expose a file from outside it, even after canonicalization.
pub fn open_regular(path: &Path, single_link: bool) -> io::Result<(File, std::fs::Metadata)> {
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt as _;
        options.custom_flags(0x0020_0000); // FILE_FLAG_OPEN_REPARSE_POINT
    }
    let file = options.open(path)?;
    let metadata = file.metadata()?;
    if !metadata.is_file() || is_link(&metadata) {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "only regular files can be read",
        ));
    }
    if single_link {
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt as _;
            require_single_link(metadata.nlink())?;
        }
        #[cfg(windows)]
        require_single_link(winapi_util::file::information(&file)?.number_of_links())?;
    }
    Ok((file, metadata))
}

pub fn check_private_file(path: &Path) -> io::Result<()> {
    match path.symlink_metadata() {
        Ok(metadata) if metadata.is_file() && !is_link(&metadata) => {
            #[cfg(unix)]
            {
                use std::os::unix::fs::MetadataExt as _;
                require_single_link(metadata.nlink())?;
            }
            #[cfg(windows)]
            open_regular(path, true)?;
            Ok(())
        }
        Ok(_) => Err(io::Error::other(format!(
            "{} is not a plain file",
            path.display()
        ))),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error),
    }
}

pub fn reject_special(path: &Path) -> io::Result<()> {
    match std::fs::symlink_metadata(path) {
        Ok(metadata) if metadata.is_file() && !is_link(&metadata) => Ok(()),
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
    let (file, _) = open_regular(path, true)?;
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
    #[cfg(unix)]
    sync_parent(path)?;
    Ok(())
}

/// Make a rename or a deletion in the folder of `path` durable.
#[cfg(unix)]
pub fn sync_parent(path: &Path) -> io::Result<()> {
    path.parent().map_or(Ok(()), sync_dir)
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
