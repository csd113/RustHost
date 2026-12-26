//! Which file names a package may contain.

use super::sums::{SIGNATURE, SUMS};
use crate::id::is_windows_device;

const MAX_PATH_BYTES: usize = 240;
const MAX_LEVELS: usize = 32;

/// Packages share the same metadata files, but each kind has its own
/// manifest and set of allowed top-level folders.
pub fn is_known_place(name: &str, manifest: &str, folders: &[&str]) -> bool {
    match name.split_once('/') {
        Some((folder, _)) => folders.contains(&folder),
        None => name == manifest || matches!(name, SUMS | SIGNATURE | "README.md" | "LICENSE"),
    }
}

/// Why `path` cannot be used in a package, if so.
pub fn problem(path: &str) -> Option<&'static str> {
    if path.is_empty() || path.len() > MAX_PATH_BYTES {
        return Some("a path must have 1 to 240 bytes");
    }
    if !path.chars().all(|c| matches!(c, ' '..='~')) {
        return Some("only printable ASCII characters are allowed");
    }
    if path.contains(['\\', ':', '*', '?', '"', '<', '>', '|']) {
        return Some("these characters are not allowed: \\ : * ? \" < > |");
    }
    if path.split('/').count() > MAX_LEVELS {
        return Some("a path may be 32 levels deep");
    }
    path.split('/').enumerate().find_map(|(level, segment)| {
        let previous = path.split('/').nth(level.wrapping_sub(1));
        segment_problem(segment, level == 1 && previous == Some("public"))
    })
}

fn segment_problem(segment: &str, below_public: bool) -> Option<&'static str> {
    if matches!(segment, "" | "." | "..") {
        return Some("empty, '.' and '..' segments are not allowed");
    }
    if segment.starts_with('.') && !(below_public && segment == ".well-known") {
        return Some("names starting with a dot are not allowed");
    }
    if segment.ends_with(['.', ' ']) {
        return Some("a name cannot end with a dot or a space");
    }
    if is_windows_device(segment.split('.').next().unwrap_or(segment)) {
        return Some("this name is reserved by Windows");
    }
    None
}
