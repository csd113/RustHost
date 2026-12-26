//! An application packed as one `.rha` file.

use std::path::Path;

use super::{Checked, Migration, check, find_programs};
use crate::{
    container::{ContainerLimits, Contents, Work, sums::SIGNATURE},
    manifest::app::AppManifest,
    problem::{Error, Problems},
    schema::Schema,
    signature::{PublisherKey, claimed_key_id},
};

/// File extension of an application package.
pub const EXTENSION: &str = "rha";

/// A checked package. Nothing of it was written to the disk.
pub struct AppPackage {
    pub(crate) contents: Contents,
    pub manifest: AppManifest,
    pub settings: Option<Schema>,
    /// In order, numbered from 1 without gaps.
    pub migrations: Vec<Migration>,
    /// The handler component.
    pub module: Option<Vec<u8>>,
}

impl AppPackage {
    /// Open a package and check its structure, its manifest, what the manifest
    /// names, and the digest of every file.
    ///
    /// A signature is only noted: see [`Self::verify_signature`].
    ///
    /// # Errors
    /// Lists every problem that could be found, or returns an I/O error.
    pub fn open(path: &Path, limits: &ContainerLimits, work: &mut Work<'_>) -> Result<Self, Error> {
        if std::fs::symlink_metadata(path)?.is_dir() {
            return Err(Problems::one("archive-structure", "archive", "is a folder").into());
        }
        let contents = Contents::open(path, limits)?;
        work.expect(contents.size());
        Self::check(contents, work)
    }

    /// Like [`Self::open`], for work that was announced already.
    pub(crate) fn check(contents: Contents, work: &mut Work<'_>) -> Result<Self, Error> {
        let mut problems = Problems::new();
        // First, so that a changed file is reported once and as that.
        if let Err(found) = contents.verify(work) {
            match found {
                Error::Invalid(found) => problems.append(found),
                Error::Io(error) => return Err(error.into()),
            }
        }
        let is_intact = problems.is_empty();
        match find_programs(contents.files(), &|name, max| contents.head(name, max)) {
            Err(Error::Invalid(found)) if is_intact => problems.append(found),
            Err(Error::Io(error)) => return Err(error.into()),
            Ok(()) | Err(Error::Invalid(_)) => {}
        }
        if !is_intact {
            return Err(problems.into());
        }
        let Checked {
            manifest,
            settings,
            migrations,
            module,
        } = check(
            contents.files(),
            &|name, max| contents.read(name, max),
            problems,
        )?;
        Ok(Self {
            contents,
            manifest,
            settings,
            migrations,
            module,
        })
    }

    /// Identifies the content; see [`Contents::digest`].
    #[must_use]
    pub fn digest(&self) -> String {
        self.contents.digest()
    }

    /// Total size of the unpacked files.
    #[must_use]
    pub fn size(&self) -> u64 {
        self.contents.size()
    }

    /// How many files it has, with its own `package.sums`.
    #[must_use]
    pub const fn file_count(&self) -> usize {
        self.contents.files().len()
    }

    #[must_use]
    pub fn is_signed(&self) -> bool {
        self.contents.signature().is_some()
    }

    /// The short key ID named by the signature. Nobody has checked it.
    #[must_use]
    pub fn claimed_key_id(&self) -> Option<String> {
        self.contents.signature().and_then(claimed_key_id)
    }

    /// Check that `key` signed this exact package.
    ///
    /// # Errors
    /// Fails if the package is unsigned or signed differently.
    pub fn verify_signature(&self, key: &PublisherKey) -> Result<(), Problems> {
        let signature = self.contents.signature().ok_or_else(|| {
            Problems::one("signature-missing", SIGNATURE, "the package is not signed")
        })?;
        key.verify(self.contents.sums_text(), signature, SIGNATURE)
    }

    /// The bytes a signature covers.
    #[must_use]
    pub fn signed_bytes(&self) -> &[u8] {
        self.contents.sums_text()
    }

    /// Write the package into the new folder `folder`.
    ///
    /// # Errors
    /// Fails on any difference from `package.sums` or any I/O error. The folder
    /// is then incomplete.
    pub fn unpack(&self, folder: &Path, work: &mut Work<'_>) -> Result<(), Error> {
        work.expect(self.contents.size());
        self.contents.unpack(folder, work)
    }
}
