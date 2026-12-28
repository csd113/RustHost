//! Space on the disk that holds a folder.

use std::path::Path;

use sysinfo::{Disk, DiskRefreshKind, Disks};

/// Bytes on a disk.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Space {
    pub available: u64,
    pub total: u64,
}

/// The space where `folder` is, as far as this can be found out, or `None` if
/// its disk or the space cannot be determined. The system and `sysinfo` leave
/// out some mounts, but not every network or memory filesystem, for example on
/// Linux. Blocking.
pub fn space(folder: &Path) -> Option<Space> {
    let only_space = DiskRefreshKind::nothing().with_storage();
    let disks = Disks::new_with_refreshed_list_specifics(only_space).ok()?;
    find(&disks, folder).map(|disk| Space {
        available: disk.available_space(),
        total: disk.total_space(),
    })
}

/// The bytes available where `folder` is, as [`space`] finds them. Blocking.
pub fn available(folder: &Path) -> Option<u64> {
    space(folder).map(|space| space.available)
}

/// By device: a path alone can name the wrong disk, because some are not listed.
#[cfg(unix)]
fn find<'a>(disks: &'a [Disk], folder: &Path) -> Option<&'a Disk> {
    use std::os::unix::fs::MetadataExt as _;
    let device = std::fs::metadata(folder).ok()?.dev();
    disks.iter().find(|disk| {
        std::fs::metadata(disk.mount_point()).is_ok_and(|metadata| metadata.dev() == device)
    })
}

#[cfg(not(unix))]
fn find<'a>(disks: &'a [Disk], folder: &Path) -> Option<&'a Disk> {
    let folder = folder.canonicalize().ok()?;
    let folder = folder.to_str()?;
    // Disks are listed without the prefix of a canonical path.
    let folder = Path::new(folder.strip_prefix(r"\\?\").unwrap_or(folder));
    disks
        .iter()
        .filter(|disk| folder.starts_with(disk.mount_point()))
        .max_by_key(|disk| disk.mount_point().as_os_str().len())
}
