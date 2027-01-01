//! Bounded file count and size of a site tree.

use crate::{host::runtime::status::SiteCounts, platform::storage::managed};
use std::path::{Path, PathBuf};

/// Maximum directory depth `scan_site` will traverse.
///
/// Prevents runaway BFS on artificially deep or adversarially-constructed
/// directory trees. A legitimate site tree is extremely unlikely to exceed
/// this depth; anything beyond it is almost certainly a mistake or an attack.
const MAX_SCAN_DEPTH: usize = 64;
/// Only the root is required for hosting. Directory reads and the bounded
/// walk provide best-effort statistics and must not decide availability.
pub fn scan_site(site_root: &Path, standalone: bool) -> crate::Result<SiteCounts> {
    if !site_root.metadata()?.is_dir() {
        return Err(std::io::Error::from(std::io::ErrorKind::NotADirectory).into());
    }
    let mut counts = SiteCounts::default();
    let mut queue: std::collections::VecDeque<(PathBuf, usize)> = std::collections::VecDeque::new();
    queue.push_back((site_root.to_path_buf(), 0));
    // Symlinks are excluded; device/inode pairs also avoid recounting aliases
    // such as bind mounts, without confusing inodes on different filesystems.
    #[cfg(unix)]
    let mut visited_inodes: std::collections::HashSet<(u64, u64)> =
        std::collections::HashSet::new();
    let mut scanned_entries = 0usize;
    'walk: while let Some((dir, depth)) = queue.pop_front() {
        if depth >= MAX_SCAN_DEPTH {
            counts.partial = true;
            continue;
        }
        if standalone && !managed::standalone_directory(site_root, &dir) {
            continue;
        }
        let Ok(entries) = std::fs::read_dir(&dir) else {
            counts.partial = true;
            continue;
        };
        for entry in entries {
            scanned_entries = scanned_entries.saturating_add(1);
            if scanned_entries > 1_000_000 {
                counts.partial = true;
                break 'walk;
            }
            let Ok((path, link_meta)) = entry.and_then(|entry| {
                let path = entry.path();
                let metadata = path.symlink_metadata()?;
                Ok((path, metadata))
            }) else {
                counts.partial = true;
                continue;
            };
            if crate::platform::storage::files::is_link(&link_meta) {
                continue;
            }
            if link_meta.is_file() {
                counts.files = counts.files.saturating_add(1);
                let Some(bytes) = counts.bytes.checked_add(link_meta.len()) else {
                    counts.partial = true;
                    break 'walk;
                };
                counts.bytes = bytes;
            } else if link_meta.is_dir() {
                #[cfg(unix)]
                {
                    use std::os::unix::fs::MetadataExt as _;
                    let ino = link_meta.ino();
                    if !visited_inodes.insert((link_meta.dev(), ino)) {
                        counts.partial = true;
                        continue;
                    }
                }
                if queue.len() >= 4096 {
                    counts.partial = true;
                    continue;
                }
                queue.push_back((path, depth.saturating_add(1)));
            }
        }
    }
    if counts.partial {
        log::warn!(
            "Site statistics are partial. A scan limit or unreadable entry prevented a complete count"
        );
    }
    Ok(counts)
}
