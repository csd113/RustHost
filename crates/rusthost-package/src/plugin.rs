//! A checked plugin package, from an `.rhp` file or an unpacked folder.

use std::{collections::BTreeMap, path::Path};

use crate::{
    MAX_MANIFEST_BYTES,
    container::{ContainerLimits, Contents, Work, path, sums::SUMS},
    manifest::{EntryPoint, PLUGIN_MANIFEST, PluginManifest},
    problem::{Error, Problems},
    schema::Schema,
    signature::{PublisherKey, claimed_key_id},
    target,
};

mod component;

/// File extension of a plugin package.
pub const EXTENSION: &str = "rhp";

pub(crate) const ROOT_FOLDERS: [&str; 4] = ["bin", "schemas", "licenses", "share"];

/// Whether `name` may be in a plugin package.
pub(crate) fn is_known_place(name: &str) -> bool {
    path::is_known_place(name, PLUGIN_MANIFEST, &ROOT_FOLDERS)
}

pub struct PluginPackage {
    pub(crate) contents: Contents,
    pub manifest: PluginManifest,
    schemas: BTreeMap<String, Schema>,
}

impl PluginPackage {
    /// Open a package and check its structure, manifest, schemas, executable
    /// format and the digest of every file.
    ///
    /// A signature is only noted: see [`Self::verify_signature`].
    ///
    /// # Errors
    /// Lists every problem that could be found, or returns an I/O error.
    pub fn open(path: &Path, limits: &ContainerLimits) -> Result<Self, Error> {
        Self::open_with_work(path, limits, &mut Work::unwatched())
    }

    /// Open and verify while reporting progress and accepting cancellation.
    ///
    /// # Errors
    /// Returns validation, cancellation or I/O failures.
    pub fn open_with_work(
        path: &Path,
        limits: &ContainerLimits,
        work: &mut Work<'_>,
    ) -> Result<Self, Error> {
        Self::check(Contents::open(path, limits)?, work)
    }

    pub(crate) fn check(contents: Contents, work: &mut Work<'_>) -> Result<Self, Error> {
        let mut problems = Problems::new();
        for name in contents.names().filter(|name| !is_known_place(name)) {
            problems.push_with_fix(
                "content-unexpected",
                name,
                "is not part of a plugin package",
                "Put extra files below share/ and licences below licenses/",
            );
        }
        for name in ["README.md", "LICENSE"] {
            if !contents.contains(name) {
                problems.push("file-missing", name, "is required in every plugin package");
            }
        }
        let manifest = contents.read(PLUGIN_MANIFEST, MAX_MANIFEST_BYTES)?;
        let manifest = String::from_utf8(manifest)
            .map_err(|_error| Problems::one("manifest-syntax", PLUGIN_MANIFEST, "must be UTF-8"))?;
        let manifest = match PluginManifest::parse(&manifest) {
            Ok(manifest) => manifest,
            Err(found) => {
                problems.append(found);
                return Err(problems.into());
            }
        };
        let schemas = read_schemas(&contents, &manifest, &mut problems)?;
        check_programs(&contents, &manifest, &mut problems)?;
        work.expect(contents.payload_size());
        match contents.verify(work) {
            Err(Error::Invalid(found)) => problems.append(found),
            verified => verified?,
        }
        Ok(problems.into_result(Self {
            contents,
            manifest,
            schemas,
        })?)
    }

    /// Read the integrity-checked component for this activation.
    ///
    /// # Errors
    /// Refuses native packages or a changed payload.
    pub fn component_bytes(&self) -> Result<Vec<u8>, Error> {
        let EntryPoint::Component { module } = &self.manifest.entry else {
            return Err(
                Problems::one("target-mismatch", PLUGIN_MANIFEST, "expected a component").into(),
            );
        };
        self.contents.read(module, component::MAX_BYTES)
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

    /// The checked schema of a file named in the manifest.
    #[must_use]
    pub fn schema(&self, file: &str) -> Option<&Schema> {
        self.schemas.get(file)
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
        self.contents.verify_signature(key)
    }

    /// Relative paths verified by this package, including the signed inventory
    /// and the signature if present. These names have passed container checks.
    pub fn names(&self) -> impl Iterator<Item = &str> {
        self.contents.names()
    }

    /// Check an unpacked copy against this package, including its two
    /// metadata files, which cannot be listed in their own inventory.
    ///
    /// # Errors
    /// Fails on any difference or read error.
    pub fn verify_copy(&self, path: &Path, limits: &ContainerLimits) -> Result<(), Error> {
        let copy = Contents::open(path, limits)?;
        if copy.sums_text() != self.signed_bytes() || copy.signature() != self.contents.signature()
        {
            return Err(
                Problems::one("sums-mismatch", SUMS, "the package metadata changed").into(),
            );
        }
        copy.verify(&mut Work::unwatched())
    }

    /// The bytes a signature covers.
    #[must_use]
    pub fn signed_bytes(&self) -> &[u8] {
        self.contents.sums_text()
    }

    /// Write the package into the new folder `folder`. Only the executable and
    /// its helpers can be run.
    ///
    /// # Errors
    /// Fails on any difference from `package.sums` or any I/O error.
    pub fn unpack(&self, folder: &Path) -> Result<(), Error> {
        self.unpack_with_work(folder, &mut Work::unwatched())
    }

    /// Extract while reporting progress and accepting cancellation.
    ///
    /// # Errors
    /// The staging directory is incomplete on error and must be discarded.
    pub fn unpack_with_work(&self, folder: &Path, work: &mut Work<'_>) -> Result<(), Error> {
        work.expect(self.contents.payload_size());
        self.contents.unpack(folder, work)?;
        #[cfg(unix)]
        if let EntryPoint::Native(process) = &self.manifest.entry {
            use std::os::unix::fs::PermissionsExt as _;
            for program in std::iter::once(&process.executable).chain(&process.helpers) {
                std::fs::set_permissions(
                    folder.join(program),
                    std::fs::Permissions::from_mode(0o700),
                )?;
            }
        }
        Ok(())
    }
}

fn read_schemas(
    contents: &Contents,
    manifest: &PluginManifest,
    problems: &mut Problems,
) -> Result<BTreeMap<String, Schema>, Error> {
    let mut schemas = BTreeMap::new();
    let mut seen = std::collections::BTreeSet::new();
    for (file, is_settings) in manifest.schema_files() {
        if !seen.insert((file, is_settings)) {
            continue;
        }
        let bytes = match contents.read(file, MAX_MANIFEST_BYTES) {
            Ok(bytes) => bytes,
            Err(Error::Invalid(found)) => {
                problems.append(found);
                continue;
            }
            Err(error) => return Err(error),
        };
        let schema = if is_settings {
            Schema::parse_settings(file, &bytes)
        } else {
            Schema::parse(file, &bytes)
        };
        match schema {
            Ok(schema) => {
                schemas.insert(file.to_owned(), schema);
            }
            Err(found) => problems.append(found),
        }
    }
    Ok(schemas)
}

fn check_programs(
    contents: &Contents,
    manifest: &PluginManifest,
    problems: &mut Problems,
) -> Result<(), Error> {
    let EntryPoint::Native(process) = &manifest.entry else {
        return component::check(contents, manifest, problems);
    };
    for helper in &process.helpers {
        if !contents.contains(helper) {
            problems.push(
                "file-missing",
                helper.as_str(),
                "missing file required by the manifest",
            );
        }
    }
    let executable = process.executable.as_str();
    if !contents.contains(executable) {
        problems.push(
            "file-missing",
            executable,
            "missing file required by the manifest",
        );
        return Ok(());
    }
    let header = contents.head(executable, target::HEADER_BYTES)?;
    if let Some(problem) = target::problem(&manifest.target, &header) {
        problems.push("target-mismatch", executable, problem);
    }
    Ok(())
}
