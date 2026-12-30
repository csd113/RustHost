//! Which file names a package may contain.

use std::{fs, path::Path};

use super::sums::{SIGNATURE, SUMS};
use crate::id::is_windows_device;
use crate::problem::{Error, Problems};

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

/// Check the nearest existing directory before creating anything. A
/// rejected destination must not leave new folders inside the source.
pub fn prepare_output(
    source: &Path,
    out: &Path,
    collected: impl Fn(&Path) -> bool,
) -> Result<(), Error> {
    let source = source.canonicalize()?;
    let absolute = std::path::absolute(out)?;
    let mut existing = absolute.as_path();
    while !existing.try_exists()? {
        // Do not resolve ".." through an as yet nonexistent directory.
        if existing.file_name().is_none() {
            return Err(std::io::Error::other("ambiguous package output folder").into());
        }
        existing = existing
            .parent()
            .ok_or_else(|| std::io::Error::other("missing output root"))?;
    }
    let check = |path: &Path| -> Result<(), Error> {
        let suffix = absolute.strip_prefix(path).map_err(std::io::Error::other)?;
        let resolved = path.canonicalize()?.join(suffix);
        if let Ok(relative) = resolved.strip_prefix(&source)
            && collected(relative)
        {
            return Err(Problems::one(
                "build-output",
                out.display().to_string(),
                "is inside the package inputs; choose another folder for the package",
            )
            .into());
        }
        Ok(())
    };
    check(existing)?;
    if existing != absolute {
        fs::create_dir_all(out)?;
        check(&absolute)?;
    }
    Ok(())
}
