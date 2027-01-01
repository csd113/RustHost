//! The container shared by `.rhp` and `.rha`: a strict ZIP archive whose
//! `package.sums` covers every file.

pub(crate) mod path;
pub(crate) mod stage;
pub mod sums;
pub(crate) mod tree;
pub(crate) mod work;
pub(crate) mod writer;
mod zip_rules;

use std::{
    collections::BTreeMap,
    fs::{self, File},
    io::{self, Read as _, Write},
    path::{Path, PathBuf},
};

use serde::{Deserialize, Serialize};

use crate::{
    problem::{Error, Problems},
    signature::PublisherKey,
    units::format_size,
};
use sums::{Hashing, SIGNATURE, SUMS, Sums};
use tree::{Kind, Tree};
use work::Watched;
pub use work::Work;
use zip_rules::Entry;

/// Expansion below this size is never suspicious.
const RATIO_FREE_BYTES: u64 = 1024 * 1024;

/// Bounds an operator can change. The defaults are provisional.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContainerLimits {
    /// Size of the package file.
    pub compressed: u64,
    /// Total size of the unpacked files.
    pub expanded: u64,
    pub files: u64,
    /// Expansion factor of one file, above its first 1 MiB.
    pub ratio: u64,
}

impl ContainerLimits {
    /// Defaults for `.rhp`.
    pub const PLUGIN: Self = Self {
        compressed: 1024 * 1024 * 1024,
        expanded: 2 * 1024 * 1024 * 1024,
        files: 20_000,
        ratio: 200,
    };

    /// Defaults for `.rha`, and for an unpacked application.
    pub const APP: Self = Self {
        compressed: 512 * 1024 * 1024,
        ..Self::PLUGIN
    };
}

enum Source {
    Archive {
        file: File,
        entries: BTreeMap<String, Entry>,
    },
    Folder(PathBuf),
}

/// The files of a package, packed or unpacked. Nothing is written to disk
/// until [`Contents::unpack`].
pub struct Contents {
    source: Source,
    /// Sizes by path, in byte order.
    files: BTreeMap<String, u64>,
    sums: Sums,
    sums_text: Vec<u8>,
    signature: Option<String>,
}

impl Contents {
    /// Open an archive, or a folder with the same files, and check everything
    /// except the digests of the files.
    ///
    /// # Errors
    /// Returns the violated rules, or an I/O error.
    pub fn open(path: &Path, limits: &ContainerLimits) -> Result<Self, Error> {
        if fs::symlink_metadata(path)?.is_dir() {
            Self::from_parts(
                Source::Folder(path.to_owned()),
                // Finder adds these to unpacked folders. Dotfiles cannot
                // be payload paths here. Archives and links remain strict.
                folder_files(path, limits, |name| {
                    Path::new(name)
                        .file_name()
                        .is_some_and(|leaf| leaf == ".DS_Store")
                })?,
            )
        } else {
            Self::archive(tree::open_regular(path)?, limits)
        }
    }

    /// Scan the handle already selected by the caller. Staging, signing and
    /// catalogue generation never have to look up the source name again.
    pub(crate) fn archive(file: File, limits: &ContainerLimits) -> Result<Self, Error> {
        let (source, files) = open_archive(file, limits)?;
        Self::from_parts(source, files)
    }

    pub(crate) const fn is_archive(&self) -> bool {
        matches!(
            self.source,
            Source::Archive {
                file: _,
                entries: _
            }
        )
    }

    fn from_parts(source: Source, files: BTreeMap<String, u64>) -> Result<Self, Error> {
        check_tree(&files)?;
        let mut contents = Self {
            source,
            files,
            sums: Sums::default(),
            sums_text: Vec::new(),
            signature: None,
        };
        if !contents.contains(SUMS) {
            return Err(
                Problems::one("sums-missing", SUMS, "the package has no package.sums").into(),
            );
        }
        contents.sums_text = contents.read(SUMS, crate::MAX_MANIFEST_BYTES.saturating_mul(8))?;
        contents.sums = Sums::parse(&contents.sums_text)?;
        contents.check_listed()?;
        if contents.contains(SIGNATURE) {
            let bytes = contents.read(SIGNATURE, crate::MAX_MANIFEST_BYTES)?;
            let text = String::from_utf8(bytes).map_err(|_error| {
                Problems::one("signature-invalid", SIGNATURE, "must be plain text")
            })?;
            contents.signature = Some(text);
        }
        Ok(contents)
    }

    #[must_use]
    pub fn contains(&self, name: &str) -> bool {
        self.files.contains_key(name)
    }

    /// Every file with its size.
    pub(crate) const fn files(&self) -> &BTreeMap<String, u64> {
        &self.files
    }

    pub fn names(&self) -> impl Iterator<Item = &str> {
        self.files.keys().map(String::as_str)
    }

    /// Total size of the unpacked files.
    #[must_use]
    pub fn size(&self) -> u64 {
        self.files
            .values()
            .fold(0, |sum, size| sum.saturating_add(*size))
    }

    /// Only payload files pass through the progress writer.
    pub(crate) fn payload_size(&self) -> u64 {
        self.sums
            .paths()
            .filter_map(|name| self.files.get(name))
            .copied()
            .fold(0, u64::saturating_add)
    }

    /// Identifies the content, however it was compressed or signed.
    #[must_use]
    pub fn digest(&self) -> String {
        sums::sha256(&self.sums_text)
    }

    /// The signed bytes.
    #[must_use]
    pub fn sums_text(&self) -> &[u8] {
        &self.sums_text
    }

    /// The text of `package.sums.minisig`. It has not been verified.
    #[must_use]
    pub fn signature(&self) -> Option<&str> {
        self.signature.as_deref()
    }

    pub(crate) fn verify_signature(&self, key: &PublisherKey) -> Result<(), Problems> {
        let signature = self.signature().ok_or_else(|| {
            Problems::one("signature-missing", SIGNATURE, "the package is not signed")
        })?;
        key.verify(self.sums_text(), signature, SIGNATURE)
    }

    /// Read one file of at most `max` bytes.
    ///
    /// # Errors
    /// Fails if the file is missing, too large or damaged.
    pub fn read(&self, name: &str, max: u64) -> Result<Vec<u8>, Error> {
        if self.files.get(name).is_some_and(|size| *size > max) {
            return Err(Problems::one(
                "file-too-large",
                name,
                format!("may have at most {}", format_size(max)),
            )
            .into());
        }
        let (bytes, digest) = self.copy(name, Vec::new())?;
        self.check_digest(name, &digest)?;
        Ok(bytes)
    }

    /// The first bytes of a file, to recognise its type. Not digest-checked.
    ///
    /// # Errors
    /// Fails if the file cannot be read.
    pub fn head(&self, name: &str, max: u64) -> Result<Vec<u8>, Error> {
        self.require(name)?;
        let head = match &self.source {
            Source::Archive { file, entries } => entries
                .get(name)
                .map_or_else(|| Ok(Vec::new()), |entry| entry.head(file, max)),
            Source::Folder(folder) => {
                let mut head = Vec::new();
                Tree::open(folder)?
                    .file(Path::new(name))?
                    .take(max)
                    .read_to_end(&mut head)
                    .map(|_count| head)
            }
        };
        head.map_err(|error| damaged(name, error))
    }

    /// Check every file against `package.sums`.
    ///
    /// # Errors
    /// Lists the files that differ.
    pub fn verify(&self, work: &mut Work<'_>) -> Result<(), Error> {
        self.each_listed(|_| Ok(io::sink()), |_| Ok(()), work)
    }

    /// Verify every file while writing it below `folder`, which must not exist.
    /// The package's own `package.sums` and signature are written too.
    ///
    /// # Errors
    /// Fails on any difference or I/O error. The folder is then incomplete.
    pub fn unpack(&self, folder: &Path, work: &mut Work<'_>) -> Result<(), Error> {
        fs::create_dir(folder)?;
        let create = |name: &str| {
            let path = folder.join(name);
            if let Some(parent) = path.parent() {
                fs::create_dir_all(parent)?;
            }
            private_file(&path)
        };
        self.each_listed(create, |file| file.sync_all(), work)?;
        let mut file = private_file(&folder.join(SUMS))?;
        file.write_all(&self.sums_text)?;
        file.sync_all()?;
        if let Some(signature) = &self.signature {
            let mut file = private_file(&folder.join(SIGNATURE))?;
            file.write_all(signature.as_bytes())?;
            file.sync_all()?;
        }
        Ok(())
    }

    fn each_listed<W: Write>(
        &self,
        mut create: impl FnMut(&str) -> io::Result<W>,
        mut close: impl FnMut(W) -> io::Result<()>,
        work: &mut Work<'_>,
    ) -> Result<(), Error> {
        let names: Vec<String> = self.sums.paths().map(str::to_owned).collect();
        let mut problems = Problems::new();
        for name in names {
            let output = Watched {
                inner: create(&name)?,
                work,
            };
            let (output, digest) = match self.copy(&name, output) {
                Err(Error::Invalid(found)) => {
                    problems.append(found);
                    continue;
                }
                copied => copied?,
            };
            close(output.inner)?;
            if let Err(found) = self.check_digest(&name, &digest) {
                problems.append(found);
            }
        }
        Ok(problems.into_result(())?)
    }

    fn check_digest(&self, name: &str, digest: &str) -> Result<(), Problems> {
        // package.sums and its signature are not listed; both are checked as such.
        match self.sums.get(name) {
            Some(expected) if expected != digest => Err(Problems::one(
                "sums-mismatch",
                name,
                "the content does not match package.sums",
            )),
            _ => Ok(()),
        }
    }

    fn check_listed(&self) -> Result<(), Problems> {
        let mut problems = Problems::new();
        for name in self
            .names()
            .filter(|name| !matches!(*name, SUMS | SIGNATURE))
        {
            if self.sums.get(name).is_none() {
                problems.push("sums-unlisted", name, "is not listed in package.sums");
            }
        }
        for name in self.sums.paths() {
            if !self.contains(name) || matches!(name, SUMS | SIGNATURE) {
                problems.push(
                    "sums-missing-file",
                    name,
                    "is listed in package.sums but not allowed or not there",
                );
            }
        }
        problems.into_result(())
    }

    /// Copy one file, and require exactly the size announced for it.
    fn copy<W: Write>(&self, name: &str, output: W) -> Result<(W, String), Error> {
        self.require(name)?;
        let mut output = Hashing::new(output);
        match &self.source {
            Source::Archive { file, entries } => entries
                .get(name)
                .map_or(Ok(()), |entry| entry.copy(file, &mut output)),
            Source::Folder(folder) => {
                let size = self.files.get(name).copied().unwrap_or_default();
                let mut file = Tree::open(folder)?
                    .file(Path::new(name))?
                    .take(size.saturating_add(1));
                io::copy(&mut file, &mut output).and_then(|copied| {
                    if copied == size {
                        Ok(())
                    } else {
                        Err(io::ErrorKind::InvalidData.into())
                    }
                })
            }
        }
        .map_err(|error| damaged(name, error))?;
        let (output, digest, _) = output.finish();
        Ok((output, digest))
    }

    fn require(&self, name: &str) -> Result<(), Problems> {
        if self.contains(name) {
            Ok(())
        } else {
            Err(Problems::one("file-missing", name, "is not in the package"))
        }
    }
}

fn damaged(name: &str, error: io::Error) -> Error {
    if error.kind() == io::ErrorKind::InvalidData {
        Problems::one(
            "file-damaged",
            name,
            "the data is damaged or has another size than announced",
        )
        .into()
    } else {
        error.into()
    }
}

fn private_file(path: &Path) -> io::Result<File> {
    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        options.mode(0o600);
    }
    options.open(path)
}

fn open_archive(
    mut file: File,
    limits: &ContainerLimits,
) -> Result<(Source, BTreeMap<String, u64>), Error> {
    let length = file.metadata()?.len();
    if length > limits.compressed {
        return Err(Problems::one(
            "limit-compressed",
            "archive",
            format!(
                "{} exceeds the limit of {}",
                format_size(length),
                format_size(limits.compressed)
            ),
        )
        .into());
    }
    let mut files = BTreeMap::new();
    let mut entries = BTreeMap::new();
    let mut problems = Problems::new();
    for entry in zip_rules::scan(&mut file, limits.files)? {
        if entry.size > RATIO_FREE_BYTES
            && entry.size > entry.compressed.saturating_mul(limits.ratio)
        {
            problems.push(
                "limit-ratio",
                entry.name.as_str(),
                format!("expands more than {} times", limits.ratio),
            );
        }
        if files.contains_key(&entry.name) {
            problems.push(
                "path-duplicate",
                entry.name.as_str(),
                "is in the archive twice",
            );
        }
        files.insert(entry.name.clone(), entry.size);
        entries.insert(entry.name.clone(), entry);
    }
    check_expanded(&files, limits, &mut problems);
    problems.into_result(())?;
    Ok((Source::Archive { file, entries }, files))
}

fn check_expanded(
    files: &BTreeMap<String, u64>,
    limits: &ContainerLimits,
    problems: &mut Problems,
) {
    let total = files
        .values()
        .fold(0_u64, |sum, size| sum.saturating_add(*size));
    if total > limits.expanded {
        problems.push(
            "limit-expanded",
            "package",
            format!(
                "the files take {}; the limit is {}",
                format_size(total),
                format_size(limits.expanded)
            ),
        );
    }
}

pub(crate) fn check_file_count(count: usize, limit: u64) -> Result<(), Problems> {
    if u64::try_from(count).unwrap_or(u64::MAX) > limit {
        return Err(Problems::one(
            "limit-files",
            "package",
            format!("there are more than {limit} files"),
        ));
    }
    Ok(())
}

/// List a folder by the rules of an archive, without the names that `ignored`
/// accepts. Links are refused, not followed.
pub(crate) fn folder_files(
    root: &Path,
    limits: &ContainerLimits,
    ignored: impl Fn(&str) -> bool,
) -> Result<BTreeMap<String, u64>, Error> {
    let mut files = BTreeMap::new();
    let mut problems = Problems::new();
    let tree = Tree::open(root)?;
    let mut waiting = vec![String::new()];
    while let Some(prefix) = waiting.pop() {
        tree.visit(Path::new(&prefix), |leaf, kind, size| {
            let name = format!("{prefix}{leaf}");
            if kind == Kind::File && ignored(&name) {
                return Ok(());
            }
            if let Some(problem) = path::problem(&name) {
                problems.push("path-unsafe", name, problem);
                return Ok(());
            }
            if kind == Kind::Directory {
                waiting.push(format!("{name}/"));
            } else if kind == Kind::File {
                files.insert(name, size);
                check_file_count(files.len(), limits.files)?;
            } else {
                problems.push("archive-entry", name, "only regular files are allowed");
            }
            Ok(())
        })?;
    }
    check_expanded(&files, limits, &mut problems);
    Ok(problems.into_result(files)?)
}

/// No two names may collide on a filesystem that ignores letter case, and no
/// name may be both a file and a folder.
pub(crate) fn check_tree(files: &BTreeMap<String, u64>) -> Result<(), Problems> {
    let mut problems = Problems::new();
    let mut names: BTreeMap<String, &str> = BTreeMap::new();
    for name in files.keys() {
        if let Some(other) = names.insert(name.to_ascii_lowercase(), name) {
            problems.push(
                "path-duplicate",
                name.as_str(),
                format!("differs from {other} only in letter case"),
            );
        }
    }
    // Folder spellings must agree too: "Bin/a" and "bin/b" are one folder on
    // some systems and two on others.
    let mut folders: BTreeMap<String, &str> = BTreeMap::new();
    for name in files.keys() {
        for (end, _) in name.match_indices('/') {
            let folder = name.get(..end).unwrap_or(name);
            let lowercase = folder.to_ascii_lowercase();
            if let Some(file) = names.get(&lowercase) {
                problems.push("path-duplicate", *file, "is both a file and a folder");
            }
            if folders
                .insert(lowercase, folder)
                .is_some_and(|other| other != folder)
            {
                problems.push(
                    "path-duplicate",
                    name.as_str(),
                    "its folder is also spelled with other letter case",
                );
            }
        }
    }
    problems.into_result(())
}
