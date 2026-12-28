//! Open a regular file relative to the same directory on both passes of the
//! writer. Directory entries are untrusted, including after the initial walk.

use std::{
    fs::File,
    io,
    path::{Component, Path},
    sync::Arc,
};

#[cfg(unix)]
use rustix::fs::{AtFlags, Dir, FileType, Mode, OFlags, openat, statat};
#[cfg(windows)]
use std::{
    os::windows::fs::{MetadataExt as _, OpenOptionsExt as _},
    path::PathBuf,
};

fn invalid() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidInput,
        "package sources must be regular files and directories without links",
    )
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Directory,
    File,
    Other,
}

#[derive(Clone)]
pub struct Tree {
    root: Arc<File>,
    #[cfg(windows)]
    path: PathBuf,
}

#[cfg(unix)]
const DIRECTORY: OFlags = OFlags::RDONLY
    .union(OFlags::CLOEXEC)
    .union(OFlags::DIRECTORY)
    .union(OFlags::NOFOLLOW);

#[cfg(windows)]
fn windows_open(path: &Path, directory: bool) -> io::Result<File> {
    // Open reparse points themselves (including junctions), never targets.
    // Omit FILE_SHARE_DELETE to pin each ancestor through the leaf open.
    let file = File::options()
        .read(true)
        .share_mode(3)
        .custom_flags(0x0200_0000 | 0x0020_0000)
        .open(path)?;
    let meta = file.metadata()?;
    if meta.file_attributes() & 0x400 != 0
        || (if directory {
            !meta.is_dir()
        } else {
            !meta.is_file()
        })
    {
        return Err(invalid());
    }
    Ok(file)
}

/// A separately selected input can have other names (Cargo commonly
/// hard-links binaries), but must itself be a regular file when opened.
pub fn open_regular(path: &Path) -> io::Result<File> {
    if !path.symlink_metadata()?.is_file() {
        return Err(invalid());
    }
    #[cfg(unix)]
    let file = {
        let flags =
            OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::NOCTTY;
        File::from(rustix::fs::open(path, flags, Mode::empty())?)
    };
    #[cfg(windows)]
    let file = File::options()
        .read(true)
        .share_mode(5)
        .custom_flags(0x0020_0000)
        .open(path)?;
    let metadata = file.metadata()?;
    #[cfg(windows)]
    if metadata.file_attributes() & 0x400 != 0 {
        return Err(invalid());
    }
    if !metadata.is_file() {
        return Err(invalid());
    }
    Ok(file)
}

impl Tree {
    pub fn open(root: &Path) -> io::Result<Self> {
        #[cfg(unix)]
        let file = File::from(rustix::fs::open(root, DIRECTORY, Mode::empty())?);
        #[cfg(windows)]
        let (file, path) = {
            let file = windows_open(root, true)?;
            let path = root.canonicalize()?;
            if Identity::of(&file)? != Identity::of(&windows_open(&path, true)?)? {
                return Err(invalid());
            }
            (file, path)
        };
        Ok(Self {
            root: Arc::new(file),
            #[cfg(windows)]
            path,
        })
    }

    pub fn identity(&self) -> io::Result<Identity> {
        Identity::of(&self.root)
    }

    #[cfg(unix)]
    fn folder(&self, relative: &Path) -> io::Result<File> {
        let mut dir = self.root.try_clone()?;
        for component in relative.components() {
            let Component::Normal(part) = component else {
                return Err(invalid());
            };
            dir = openat(&dir, part, DIRECTORY, Mode::empty())?.into();
        }
        Ok(dir)
    }

    #[cfg(windows)]
    fn folder(&self, relative: &Path) -> io::Result<(PathBuf, Vec<File>)> {
        let mut path = self.path.clone();
        let mut parents = Vec::new();
        for component in relative.components() {
            let Component::Normal(part) = component else {
                return Err(invalid());
            };
            path.push(part);
            parents.push(windows_open(&path, true)?);
        }
        Ok((path, parents))
    }

    #[cfg(unix)]
    pub fn visit(
        &self,
        relative: &Path,
        mut visit: impl FnMut(&str, Kind, u64) -> Result<(), crate::Error>,
    ) -> Result<(), crate::Error> {
        use std::ffi::CStr;
        let dir = self.folder(relative)?;
        for entry in Dir::read_from(&dir).map_err(io::Error::from)? {
            let entry = entry.map_err(io::Error::from)?;
            let name: &CStr = entry.file_name();
            if matches!(name.to_bytes(), b"." | b"..") {
                continue;
            }
            let metadata =
                statat(&dir, name, AtFlags::SYMLINK_NOFOLLOW).map_err(io::Error::from)?;
            let kind = match FileType::from_raw_mode(metadata.st_mode) {
                FileType::Directory => Kind::Directory,
                FileType::RegularFile if metadata.st_nlink == 1 => Kind::File,
                _ => Kind::Other,
            };
            visit(
                name.to_str().map_err(|_error| invalid())?,
                kind,
                u64::try_from(metadata.st_size).map_err(|_error| invalid())?,
            )?;
        }
        Ok(())
    }

    #[cfg(windows)]
    pub fn visit(
        &self,
        relative: &Path,
        mut visit: impl FnMut(&str, Kind, u64) -> Result<(), crate::Error>,
    ) -> Result<(), crate::Error> {
        let (folder, _parents) = self.folder(relative)?;
        for entry in std::fs::read_dir(folder)? {
            let entry = entry?;
            let meta = entry.metadata()?;
            let kind = if meta.file_attributes() & 0x400 != 0 {
                Kind::Other
            } else if meta.is_dir() {
                Kind::Directory
            } else if meta.is_file() {
                Kind::File
            } else {
                Kind::Other
            };
            visit(
                entry.file_name().to_str().ok_or_else(invalid)?,
                kind,
                meta.len(),
            )?;
        }
        Ok(())
    }

    /// Each component is opened separately. A check of the final component
    /// alone would allow a linked parent between enumeration and the read.
    pub fn file(&self, name: &Path) -> io::Result<File> {
        let parent = name.parent().ok_or_else(invalid)?;
        let leaf = name.file_name().ok_or_else(invalid)?;
        #[cfg(unix)]
        let file = {
            use std::os::unix::fs::MetadataExt as _;
            let dir = self.folder(parent)?;
            let flags = OFlags::RDONLY
                | OFlags::CLOEXEC
                | OFlags::NOFOLLOW
                | OFlags::NONBLOCK
                | OFlags::NOCTTY;
            let file = File::from(openat(&dir, leaf, flags, Mode::empty())?);
            let metadata = file.metadata()?;
            if !metadata.is_file() || metadata.nlink() != 1 {
                return Err(invalid());
            }
            file
        };
        #[cfg(windows)]
        let file = {
            let (folder, _parents) = self.folder(parent)?;
            let file = windows_open(&folder.join(leaf), false)?;
            if winapi_util::file::information(&file)?.number_of_links() != 1 {
                return Err(invalid());
            }
            file
        };
        Ok(file)
    }
}

/// An open object, not the spelling of its path.
#[derive(PartialEq, Eq)]
pub struct Identity(u64, u64);

impl Identity {
    pub fn of(file: &File) -> io::Result<Self> {
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt as _;
            let meta = file.metadata()?;
            Ok(Self(meta.dev(), meta.ino()))
        }
        #[cfg(windows)]
        {
            let info = winapi_util::file::information(file)?;
            Ok(Self(info.volume_serial_number(), info.file_index()))
        }
    }
}
