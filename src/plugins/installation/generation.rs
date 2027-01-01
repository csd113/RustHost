//! Native launch images. The install location is never the spawn location.
//! Make one independent, verified copy on the first launch of an activation.
//! Keep it private and immutable to ordinary writers for the entire lifetime
//! of its processes. Never link a live image into the changeable store.
//!
//! This protects against damaged installations and overlapping operations.
//! A native plugin is still trusted with the operator's OS account. In
//! particular the owner can change Unix permissions or interfere with the
//! host itself. This is not a sandbox against a hostile same-account process.

use std::{
    collections::BTreeMap,
    fs::{self, File, Metadata},
    io,
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
    time::SystemTime,
};

use rusthost_package::{container::ContainerLimits, plugin::PluginPackage};
#[cfg(unix)]
use std::os::unix::fs::MetadataExt as _;

use crate::platform::storage::{files, private_dir::restrict_to_owner};
use crate::plugins::{
    endpoint::random_name,
    failure::{CallError, NOT_TRUSTED, Result, failed, refuse},
    plugin::lock,
};

/// A cheap change detector, not the proof of content. The copy is verified
/// against the approved in-memory digests while it is being written.
#[derive(PartialEq, Eq)]
struct Stamp {
    length: u64,
    modified: SystemTime,
    #[cfg(unix)]
    identity: (u64, u64, i64, i64),
    #[cfg(windows)]
    created: SystemTime,
}

fn changed() -> CallError {
    refuse(
        NOT_TRUSTED,
        "the plugin package changed since activation. Restore the approved files and restart the plugin",
    )
}

impl Stamp {
    fn of(metadata: &Metadata) -> Result<Self> {
        if files::is_link(metadata) {
            return Err(changed());
        }
        Ok(Self {
            length: metadata.len(),
            modified: metadata.modified().map_err(|_error| changed())?,
            #[cfg(unix)]
            identity: (
                metadata.dev(),
                metadata.ino(),
                metadata.ctime(),
                metadata.ctime_nsec(),
            ),
            #[cfg(windows)]
            created: metadata.created().map_err(|_error| changed())?,
        })
    }

    #[cfg(unix)]
    const fn same_directory(&self, other: &Self) -> bool {
        self.identity.0 == other.identity.0 && self.identity.1 == other.identity.1
    }

    #[cfg(windows)]
    fn same_directory(&self, other: &Self) -> bool {
        self.created == other.created
    }

    fn file(path: &Path) -> Result<Self> {
        let metadata = path.symlink_metadata().map_err(|_error| changed())?;
        if !metadata.is_file() {
            return Err(changed());
        }
        Self::of(&metadata)
    }
}

struct Inventory {
    root: PathBuf,
    directories: BTreeMap<PathBuf, Stamp>,
    files: BTreeMap<PathBuf, Stamp>,
}

impl Inventory {
    fn record(root: PathBuf, package: &PluginPackage) -> Result<Self> {
        let mut directories = BTreeMap::new();
        let mut files = BTreeMap::new();
        for name in package.names() {
            let path = root.join(name);
            for parent in path.ancestors().skip(1) {
                if !parent.starts_with(&root) || directories.contains_key(parent) {
                    break;
                }
                let metadata = parent.symlink_metadata().map_err(|_error| changed())?;
                if !metadata.is_dir() {
                    return Err(changed());
                }
                directories.insert(parent.to_owned(), Stamp::of(&metadata)?);
            }
            let stamp = Stamp::file(&path)?;
            files.insert(path, stamp);
        }
        Ok(Self {
            root,
            directories,
            files,
        })
    }

    // A Finder visit changes directory timestamps. Only installed folders
    // may contain this unlisted regular file. Launch images stay exact.
    fn check_entries(&self, dir: &Path) -> Result<()> {
        for entry in fs::read_dir(dir).map_err(|_error| changed())? {
            let entry = entry.map_err(|_error| changed())?;
            let path = entry.path();
            if !self.files.contains_key(&path) && !self.directories.contains_key(&path) {
                if entry.file_name() != ".DS_Store" {
                    return Err(changed());
                }
                Stamp::file(&path)?;
            }
        }
        Ok(())
    }

    fn check(&self, installed: bool) -> Result<()> {
        for (dir, stamp) in &self.directories {
            let metadata = dir.symlink_metadata().map_err(|_error| changed())?;
            let current = Stamp::of(&metadata)?;
            if !metadata.is_dir() || !stamp.same_directory(&current) {
                return Err(changed());
            }
            if current != *stamp {
                if !installed {
                    return Err(changed());
                }
                self.check_entries(dir)?;
            }
        }
        for (path, stamp) in &self.files {
            if Stamp::file(path)? != *stamp {
                return Err(changed());
            }
        }
        Ok(())
    }
}

/// One installation, even if the same ID and version are installed again.
pub(in crate::plugins) struct Generation {
    installed: Inventory,
    image: Mutex<Option<Arc<Image>>>,
}

impl Generation {
    pub fn new(path: PathBuf, package: &PluginPackage) -> Result<Self> {
        files::check_dirs(&path, 3).map_err(|_error| changed())?;
        Ok(Self {
            installed: Inventory::record(path, package)?,
            image: Mutex::default(),
        })
    }

    pub fn check_installed(&self) -> Result<()> {
        files::check_dirs(&self.installed.root, 3).map_err(|_error| changed())?;
        self.installed.check(true)
    }

    /// Blocking. Subsequent process starts only compare metadata. Calls using
    /// a running process do neither a tree walk nor any image I/O.
    pub fn image(
        &self,
        run: &Path,
        package: &PluginPackage,
        limits: &ContainerLimits,
    ) -> Result<Arc<Image>> {
        let mut current = lock(&self.image);
        self.check_installed()?;
        if let Some(image) = current.as_ref() {
            let image = Arc::clone(image);
            drop(current);
            image.folder.verify().map_err(|_error| changed())?;
            image.contents.check(false)?;
            return Ok(image);
        }
        let image = Arc::new(Image::create(run, package, limits)?);
        self.check_installed()?;
        *current = Some(Arc::clone(&image));
        drop(current);
        Ok(image)
    }
}

pub(in crate::plugins) struct Image {
    // Close the pins before removing the image on Windows.
    executable: File,
    #[cfg(windows)]
    _pins: Vec<File>,
    contents: Inventory,
    path: PathBuf,
    folder: Folder,
}

impl Image {
    fn create(run: &Path, package: &PluginPackage, limits: &ContainerLimits) -> Result<Self> {
        let rusthost_package::manifest::EntryPoint::Native(process) = &package.manifest.entry
        else {
            return Err(changed());
        };
        let folder =
            Folder::create(run).map_err(failed("Could not reserve a private launch directory"))?;
        let root = folder.path.join("package");
        package
            .unpack(&root)
            .map_err(crate::plugins::failure::invalid_package)?;
        let path = root.join(&process.executable);
        let tree = Inventory::record(root, package)?;
        #[cfg(unix)]
        let tree = {
            use std::os::unix::fs::PermissionsExt as _;
            for file in tree.files.keys().chain(tree.directories.keys()) {
                let handle = open(file).map_err(|_error| changed())?;
                let mut mode = handle.metadata().map_err(|_error| changed())?.permissions();
                mode.set_mode(mode.mode() & 0o500);
                handle
                    .set_permissions(mode)
                    .map_err(failed("Could not protect a plugin launch file"))?;
            }
            restrict_read_only(&folder.path)
                .map_err(failed("Could not protect the launch directory"))?;
            Inventory::record(tree.root, package)?
        };
        #[cfg(windows)]
        let pins = tree
            .directories
            .keys()
            .chain(tree.files.keys())
            .map(|path| open(path))
            .collect::<io::Result<Vec<_>>>()
            .map_err(failed("Could not protect a plugin launch file"))?;
        let executable = open(&path).map_err(|_error| changed())?;
        // Re-read after protection is in force. In particular, no file
        // exchanged during construction can become the cached executable.
        package
            .verify_copy(&tree.root, limits)
            .map_err(|_error| changed())?;
        tree.check(false)?;
        Ok(Self {
            executable,
            #[cfg(windows)]
            _pins: pins,
            contents: tree,
            path,
            folder,
        })
    }

    pub fn check_program(&self) -> Result<()> {
        self.folder.verify().map_err(|_error| changed())?;
        let metadata = self.executable.metadata().map_err(|_error| changed())?;
        let approved = self.contents.files.get(&self.path).ok_or_else(changed)?;
        if Stamp::of(&metadata)? == *approved && Stamp::file(&self.path)? == *approved {
            Ok(())
        } else {
            Err(changed())
        }
    }

    pub fn program(&self) -> Result<PathBuf> {
        self.check_program()?;
        #[cfg(target_os = "linux")]
        {
            use std::os::fd::AsRawFd as _;
            Ok(PathBuf::from(format!(
                "/proc/self/fd/{}",
                self.executable.as_raw_fd()
            )))
        }
        #[cfg(not(target_os = "linux"))]
        Ok(self.path.clone())
    }
}

fn open(path: &Path) -> io::Result<File> {
    let mut options = File::options();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt as _;
        // FILE_SHARE_READ only. Include directories and open reparse points
        // themselves so an alias is never accepted in place of a regular file.
        options
            .share_mode(1)
            .custom_flags(0x0200_0000 | 0x0020_0000);
    }
    let file = options.open(path)?;
    if files::is_link(&file.metadata()?) {
        return Err(io::Error::other("a launch file is a link"));
    }
    Ok(file)
}

struct Folder {
    path: PathBuf,
    identity: files::DirectoryId,
}

impl Folder {
    fn create(run: &Path) -> io::Result<Self> {
        files::check_dirs(run, 3)?;
        files::create_dir_all(run)?;
        restrict_to_owner(run)?;
        let path = run.join(format!("image-{}", random_name(16)?));
        fs::create_dir(&path)?;
        let identity = files::DirectoryId::read(&path)?;
        Ok(Self { path, identity })
    }

    fn verify(&self) -> io::Result<()> {
        files::check_dirs(&self.path, 4)?;
        self.identity.verify(&self.path)
    }
}

impl Drop for Folder {
    fn drop(&mut self) {
        if let Err(error) = self.verify().and_then(|()| discard(&self.path)) {
            log::warn!("Failed to remove a private launch directory: {error}");
        }
    }
}

#[cfg(unix)]
fn restrict_read_only(path: &Path) -> io::Result<()> {
    use std::os::unix::fs::PermissionsExt as _;
    open(path)?.set_permissions(fs::Permissions::from_mode(0o500))
}

/// Only directory permissions have to be restored to unlink the files.
/// Never follow a link while cleaning up, including after a crash.
pub(in crate::plugins) fn discard(root: &Path) -> io::Result<()> {
    if !files::check_dir(root)? {
        return Ok(());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let mut waiting = vec![root.to_owned()];
        while let Some(directory) = waiting.pop() {
            open(&directory)?.set_permissions(fs::Permissions::from_mode(0o700))?;
            for entry in fs::read_dir(&directory)? {
                let entry = entry?;
                if entry.file_type()?.is_dir() {
                    waiting.push(entry.path());
                }
            }
        }
    }
    fs::remove_dir_all(root)
}
