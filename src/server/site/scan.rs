//! Bounded file count and size of a site tree.

use std::path::{Path, PathBuf};

/// Maximum directory depth `scan_site` will traverse.
///
/// Prevents runaway BFS on artificially deep or adversarially-constructed
/// directory trees. A legitimate site tree is extremely unlikely to exceed
/// this depth; anything beyond it is almost certainly a mistake or an attack.
const MAX_SCAN_DEPTH: usize = 64;
/// Recursively count files and total bytes in `site_root` (BFS traversal).
///
/// Symlinks are excluded. Failed reads or traversal limits fail the scan so a
/// reload cannot publish statistics from an incomplete tree.
///
/// # Errors
///
/// Returns [`crate::AppError::Io`] for filesystem failures or traversal limits.
///
/// Blocking.
pub fn scan_site(site_root: &Path) -> crate::Result<(u32, u64)> {
    let mut count = 0u32;
    let mut bytes = 0u64;
    let mut queue: std::collections::VecDeque<(PathBuf, usize)> = std::collections::VecDeque::new();
    queue.push_back((site_root.to_path_buf(), 0));
    // Symlinks are excluded; device/inode pairs also avoid recounting aliases
    // such as bind mounts, without confusing inodes on different filesystems.
    #[cfg(unix)]
    let mut visited_inodes: std::collections::HashSet<(u64, u64)> =
        std::collections::HashSet::new();
    let mut scanned_entries = 0usize;
    while let Some((dir, depth)) = queue.pop_front() {
        if depth >= MAX_SCAN_DEPTH {
            return Err(std::io::Error::other("site scan exceeds depth limit").into());
        }
        let entries = std::fs::read_dir(&dir)?;
        for entry in entries {
            scanned_entries = scanned_entries.saturating_add(1);
            if scanned_entries > 1_000_000 {
                return Err(std::io::Error::other("site scan exceeds one million entries").into());
            }
            let path = entry?.path();
            let link_meta = std::fs::symlink_metadata(&path)?;
            if link_meta.file_type().is_symlink() {
                log::warn!("Skipping symlink during site scan: {}", path.display());
                continue;
            }
            if link_meta.is_file() {
                count = count.saturating_add(1);
                bytes = bytes.checked_add(link_meta.len()).ok_or_else(|| {
                    std::io::Error::other("site size exceeds the supported byte count")
                })?;
            } else if link_meta.is_dir() {
                #[cfg(unix)]
                {
                    use std::os::unix::fs::MetadataExt as _;
                    let ino = link_meta.ino();
                    if !visited_inodes.insert((link_meta.dev(), ino)) {
                        log::warn!(
                            "Directory cycle detected at {} (inode {ino}), skipping",
                            path.display()
                        );
                        continue;
                    }
                }
                if queue.len() >= 4096 {
                    return Err(
                        std::io::Error::other("site scan exceeds pending directory limit").into(),
                    );
                }
                queue.push_back((path, depth.saturating_add(1)));
            }
        }
    }
    Ok((count, bytes))
}
