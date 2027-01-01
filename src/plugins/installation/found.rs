//! What the packages in the plugins folder are, for showing them.
//!
//! Checking a package reads all of it, and the folder is shown again and again.
//! So the answer is kept until the size or the time of a file changes. Nothing
//! is installed because of it: an installation checks the bytes it uses.

use std::{
    collections::{BTreeMap, hash_map::DefaultHasher},
    fs,
    hash::{Hash as _, Hasher as _},
    io,
    path::{Path, PathBuf},
    sync::Mutex,
    time::{Duration, SystemTime},
};

use rusthost_package::{Version, id::PackageId};

use crate::plugins::{plugin::lock, views::FoundPackage};

/// A file that changed just now can change again without a new time.
const SETTLED: Duration = Duration::from_secs(2);

/// ID and version, or why it cannot be installed.
type Answer = Result<(PackageId, Version), String>;

#[derive(Default)]
pub struct Found(Mutex<BTreeMap<PathBuf, (u64, Answer)>>);

impl Found {
    /// Look at `paths`, and forget every other one. Blocking. Only one caller at
    /// a time looks, so that nothing is read twice.
    pub fn look(&self, paths: Vec<PathBuf>, open: impl Fn(&Path) -> Answer) -> Vec<FoundPackage> {
        let mut known = lock(&self.0);
        let mut kept = BTreeMap::new();
        let found = paths
            .into_iter()
            .map(|path| {
                let stamp = stamp(&path);
                let before = known.remove(&path);
                let package = match before {
                    Some((before, package)) if Some(before) == stamp => package,
                    _ => open(&path),
                };
                if let Some(stamp) = stamp {
                    kept.insert(path.clone(), (stamp, package.clone()));
                }
                FoundPackage { path, package }
            })
            .collect();
        *known = kept;
        drop(known);
        found
    }
}

/// The names, sizes and times of a package file, or of all files of an unpacked
/// package. `None` if they cannot be relied on.
fn stamp(path: &Path) -> Option<u64> {
    let mut hasher = DefaultHasher::new();
    let newest = add(path, &mut hasher).ok()?;
    let age = SystemTime::now().duration_since(newest).ok()?;
    (age > SETTLED).then(|| hasher.finish())
}

/// Returns the time of the latest change. Links are not followed.
fn add(path: &Path, hasher: &mut DefaultHasher) -> io::Result<SystemTime> {
    let metadata = fs::symlink_metadata(path)?;
    let mut newest = metadata.modified()?;
    (path, metadata.len(), newest, metadata.is_dir()).hash(hasher);
    if metadata.is_dir() {
        let mut entries = fs::read_dir(path)?
            .map(|entry| entry.map(|entry| entry.path()))
            .collect::<io::Result<Vec<_>>>()?;
        entries.sort();
        for entry in entries {
            newest = newest.max(add(&entry, hasher)?);
        }
    }
    Ok(newest)
}

#[cfg(test)]
#[path = "../../tests/unit/plugins/found.rs"]
mod tests;
