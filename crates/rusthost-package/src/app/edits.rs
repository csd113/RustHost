//! What an operator changed in an installed application.

use std::{
    collections::BTreeSet,
    fs::File,
    io,
    path::{Path, PathBuf},
};

use super::{PUBLIC, is_clutter};
use crate::{
    MAX_MANIFEST_BYTES,
    container::sums::{Hashing, SIGNATURE, SUMS, Sums, sha256},
};

/// The differences between a folder and the package that it came from.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Edits {
    /// Its `package.sums` is not the one of the package, so nothing tells which
    /// files belong to it.
    pub is_unknown: bool,
    /// Added or edited files, links and special files.
    pub changed: Vec<PathBuf>,
    /// Files of the package that are not there any more.
    pub missing: Vec<String>,
}

impl Edits {
    /// Paths that are not below `public/`: the code that was approved differs.
    pub fn private(&self) -> impl Iterator<Item = String> {
        let missing = self.missing.iter().map(Path::new);
        let all = self.changed.iter().map(PathBuf::as_path).chain(missing);
        all.filter(|path| !path.starts_with(PUBLIC))
            .map(|path| path.display().to_string())
    }
}

/// Compare the folder `root` with the package whose digest is `digest`. Links
/// are never followed.
///
/// # Errors
/// Fails if a folder or a file cannot be read.
pub fn edits(root: &Path, digest: &str) -> io::Result<Edits> {
    compare(root, digest, false)
}

/// Include unlisted sidecars when retiring a tree. Neither a clutter name
/// nor a signature filename proves that the package supplied the file.
///
/// # Errors
/// Fails if a folder or a file cannot be read.
pub fn edits_to_keep(root: &Path, digest: &str) -> io::Result<Edits> {
    compare(root, digest, true)
}

fn compare(root: &Path, digest: &str, retiring: bool) -> io::Result<Edits> {
    let sums = read_sums(root)?
        .filter(|text| sha256(text) == digest)
        .and_then(|text| Sums::parse(&text).ok());
    let Some(sums) = sums else {
        return Ok(Edits {
            is_unknown: true,
            ..Edits::default()
        });
    };
    let mut edits = Edits::default();
    let mut found = BTreeSet::new();
    let mut waiting = vec![PathBuf::new()];
    while let Some(folder) = waiting.pop() {
        for entry in std::fs::read_dir(root.join(&folder))? {
            let entry = entry?;
            let path = folder.join(entry.file_name());
            let kind = entry.file_type()?;
            if kind.is_dir() {
                waiting.push(path);
                continue;
            }
            // As in a package, whatever the system uses.
            let name = path
                .iter()
                .map(|part| part.to_string_lossy())
                .collect::<Vec<_>>()
                .join("/");
            let listed = sums.get(&name);
            // A package may ship a file with a name that is clutter elsewhere.
            if name == SUMS
                || (!retiring && (name == SIGNATURE || (listed.is_none() && is_clutter(&name))))
            {
                continue;
            }
            let is_same = match listed {
                Some(expected) if kind.is_file() => digest_of(&entry.path())? == expected,
                _ => false,
            };
            if !is_same {
                edits.changed.push(path);
            }
            found.insert(name);
        }
    }
    edits.changed.sort();
    edits.missing = sums
        .paths()
        .filter(|path| !found.contains(*path))
        .map(str::to_owned)
        .collect();
    Ok(edits)
}

fn read_sums(root: &Path) -> io::Result<Option<Vec<u8>>> {
    let path = root.join(SUMS);
    match std::fs::symlink_metadata(&path) {
        Ok(metadata)
            if metadata.is_file() && metadata.len() <= MAX_MANIFEST_BYTES.saturating_mul(8) =>
        {
            std::fs::read(path).map(Some)
        }
        Ok(_) => Ok(None),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error),
    }
}

pub(super) fn digest_of(path: &Path) -> io::Result<String> {
    let mut hash = Hashing::new(io::sink());
    io::copy(&mut File::open(path)?, &mut hash)?;
    Ok(hash.finish().1)
}
