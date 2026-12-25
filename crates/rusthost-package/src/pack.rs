//! Building plugin packages, and signing packages and catalogues.
//!
//! Only `rusthost-pack` and tests use this module. A `RustHost` server never
//! handles a private key.

use std::{
    collections::BTreeMap,
    fs::{self, File},
    io,
    path::{Path, PathBuf},
};

use serde::Deserialize;
use toml::{Table, Value};

use crate::{
    FORMAT,
    catalogue::{Artifact, CATALOGUE, Catalogue, Entry, Publisher, Release},
    container::{
        ContainerLimits, Work,
        sums::{Hashing, SIGNATURE, SUMS},
        writer::{Input, write_archive},
    },
    manifest::{PLUGIN_MANIFEST, PluginManifest},
    package::Package,
    plugin::{EXTENSION, PluginPackage, is_known_place},
    problem::{Error, Problems},
    signature::PublisherKey,
};

/// Optional file beside the packages that describes the catalogue.
pub const CATALOGUE_SOURCE: &str = "catalogue.toml";

/// An unlocked private key, kept in memory only while signing.
pub struct SigningKey(minisign::SecretKey);

impl SigningKey {
    /// Read a key file written by the standard minisign tool.
    ///
    /// An encrypted key without a `password` asks for it on the terminal.
    ///
    /// # Errors
    /// Fails if the file is not such a key or the password is wrong.
    pub fn load(path: &Path, password: Option<String>) -> Result<Self, Error> {
        let invalid = |error: minisign::PError| {
            Problems::one("key-invalid", path.display().to_string(), error.to_string())
        };
        let text = fs::read_to_string(path)?;
        let sealed = || minisign::SecretKeyBox::from_string(&text).map_err(invalid);
        let key = match sealed()?.into_unencrypted_secret_key() {
            Ok(key) => key,
            Err(_encrypted) => sealed()?.into_secret_key(password).map_err(invalid)?,
        };
        if key.algorithm() != minisign::KeyAlgorithm::Ed25519 {
            return Err(Problems::one(
                "key-invalid",
                path.display().to_string(),
                "only Ed25519 keys are supported",
            )
            .into());
        }
        Ok(Self(key))
    }

    /// The public half, as operators see it.
    ///
    /// # Errors
    /// Fails if the key is damaged.
    pub fn public(&self) -> Result<PublisherKey, Error> {
        let key = minisign::PublicKey::from_secret_key(&self.0).map_err(io::Error::other)?;
        Ok(key
            .to_base64()
            .parse()
            .map_err(io::Error::other::<String>)?)
    }

    /// Sign `content`, and check the result before returning it.
    fn sign(&self, content: &[u8], file: &str) -> Result<String, Error> {
        let comment = format!("file:{file}");
        let signature = minisign::sign(None, &self.0, content, Some(&comment), None)
            .map_err(io::Error::other)?
            .into_string();
        self.public()?.verify(content, &signature, file)?;
        Ok(signature)
    }
}

pub struct PluginBuild<'a> {
    /// `plugin.toml` in the plugin's source tree. The other package files are
    /// taken from the same folder.
    pub manifest: &'a Path,
    /// The compiled program.
    pub binary: &'a Path,
    /// Rust target triple.
    pub target: &'a str,
    /// Folder for the finished package.
    pub out: &'a Path,
}

/// Build an unsigned `.rhp` and return its path and package digest.
///
/// # Errors
/// Lists everything that would stop the package from being installed.
pub fn build_plugin(build: &PluginBuild<'_>) -> Result<(PathBuf, String), Error> {
    let source = build
        .manifest
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let text = fs::read_to_string(build.manifest)?;
    let text = manifest_for_target(&text, build.target)?;
    let manifest = PluginManifest::parse(&text)?;
    let mut files = package_files(source)?;
    files.insert(
        manifest.process.executable.clone(),
        file_input(build.binary.to_owned())?,
    );
    files.insert(PLUGIN_MANIFEST.to_owned(), Input::Bytes(text.into_bytes()));
    let name = format!(
        "{}-{}-{}.{EXTENSION}",
        manifest.id, manifest.version, manifest.target
    );
    fs::create_dir_all(build.out)?;
    let path = build.out.join(name);
    let staged = write_beside(&path, files, None)?;
    // The installer's own checks decide whether the result is valid.
    let digest =
        PluginPackage::open(&staged, &ContainerLimits::PLUGIN).map(|package| package.digest());
    publish(&staged, &path, digest)
}

/// Add or replace the signature of a package of either kind. Its digest does
/// not change.
///
/// # Errors
/// Fails if the package is not valid or cannot be replaced.
pub fn sign_package(path: &Path, key: &SigningKey) -> Result<String, Error> {
    let open = |path: &Path| {
        Package::open(
            path,
            &ContainerLimits::APP,
            &ContainerLimits::PLUGIN,
            &mut Work::unwatched(),
        )
    };
    let package = open(path)?;
    let digest = package.digest();
    let signature = key.sign(package.signed_bytes(), SUMS)?;
    let unpacked = path.with_extension("unpacked.tmp");
    if unpacked.exists() {
        fs::remove_dir_all(&unpacked)?;
    }
    let staged = package
        .unpack(&unpacked)
        .and_then(|()| write_beside(path, all_files(&unpacked, |_| true)?, Some(signature)));
    fs::remove_dir_all(&unpacked)?;
    let staged = staged?;
    let checked = open(&staged).and_then(|signed| {
        signed.verify_signature(&key.public()?)?;
        if signed.digest() != digest {
            return Err(io::Error::other("the package digest changed while signing").into());
        }
        Ok(digest)
    });
    Ok(publish(&staged, path, checked)?.1)
}

/// Move a checked file to its final name, or remove it.
fn publish(
    staged: &Path,
    path: &Path,
    checked: Result<String, Error>,
) -> Result<(PathBuf, String), Error> {
    match checked {
        Ok(digest) => {
            fs::rename(staged, path)?;
            Ok((path.to_owned(), digest))
        }
        Err(error) => {
            fs::remove_file(staged)?;
            Err(error)
        }
    }
}

/// Set the target, and give programs their Windows extension.
fn manifest_for_target(text: &str, target: &str) -> Result<String, Error> {
    let mut table: Table = text.parse().map_err(|error: toml::de::Error| {
        Problems::one("manifest-syntax", PLUGIN_MANIFEST, error.to_string())
    })?;
    if let Some(Value::Table(compatibility)) = table.get_mut("compatibility") {
        compatibility.insert("target".to_owned(), Value::String(target.to_owned()));
    }
    if target.contains("-windows-")
        && let Some(Value::Table(process)) = table.get_mut("process")
    {
        if let Some(executable) = process.get_mut("executable") {
            add_exe(executable);
        }
        if let Some(Value::Array(helpers)) = process.get_mut("helpers") {
            helpers.iter_mut().for_each(add_exe);
        }
    }
    Ok(toml::to_string(&table).map_err(io::Error::other)?)
}

fn add_exe(program: &mut Value) {
    if let Value::String(path) = program
        && Path::new(path.as_str()).extension().is_none()
    {
        path.push_str(".exe");
    }
}

fn file_input(path: PathBuf) -> io::Result<Input> {
    let size = fs::metadata(&path)?.len();
    Ok(Input::File { path, size })
}

/// Everything in `source` that belongs in a plugin package. Other files, such
/// as the plugin's own source code, are left out.
fn package_files(source: &Path) -> io::Result<BTreeMap<String, Input>> {
    all_files(source, is_known_place)
}

/// The files of a folder in places that `is_wanted` accepts, without the ones
/// that are made for each archive.
fn all_files(
    source: &Path,
    is_wanted: impl Fn(&str) -> bool,
) -> io::Result<BTreeMap<String, Input>> {
    let mut files = BTreeMap::new();
    let mut waiting = vec![(source.to_owned(), String::new())];
    while let Some((folder, prefix)) = waiting.pop() {
        for entry in fs::read_dir(folder)? {
            let entry = entry?;
            let name = format!("{prefix}{}", entry.file_name().to_string_lossy());
            let hidden = name.rsplit('/').next().is_some_and(|name| {
                // The only one that a package may contain.
                name.starts_with('.') && name != ".well-known"
            });
            if entry.path().is_dir() {
                if !hidden && is_wanted(&format!("{name}/")) {
                    waiting.push((entry.path(), format!("{name}/")));
                }
            } else if !hidden && is_wanted(&name) && !matches!(name.as_str(), SUMS | SIGNATURE) {
                files.insert(name, file_input(entry.path())?);
            }
        }
    }
    Ok(files)
}

/// Write a reproducible archive beside `path` and return its temporary name.
fn write_beside(
    path: &Path,
    files: BTreeMap<String, Input>,
    signature: Option<String>,
) -> Result<PathBuf, Error> {
    let staged = path.with_extension("package.tmp");
    let file = File::create(&staged)?;
    write_archive(file, files, signature, &mut Work::unwatched())?;
    Ok(staged)
}

/// `catalogue.toml`, written by the publisher.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CatalogueSource {
    publisher: Publisher,
    /// Download address; `<id>`, `<version>` and `<file>` are replaced.
    url: String,
    /// Release notes by `"<id> <version>"`.
    #[serde(default)]
    notes: BTreeMap<String, String>,
}

/// Write `catalogue.json` and its signature into `folder` for the signed
/// packages in it.
///
/// `generated` is an RFC 3339 time.
///
/// # Errors
/// Fails if `catalogue.toml` is missing, or a package is invalid or not signed
/// by `key`.
pub fn build_catalogue(
    folder: &Path,
    serial: u64,
    generated: String,
    key: &SigningKey,
) -> Result<PathBuf, Error> {
    let source = fs::read_to_string(folder.join(CATALOGUE_SOURCE))?;
    let source: CatalogueSource = toml::from_str(&source)
        .map_err(|error| Problems::one("catalogue-source", CATALOGUE_SOURCE, error.to_string()))?;
    let publisher_key = key.public()?;
    let mut packages: Vec<PathBuf> = fs::read_dir(folder)?
        .map(|entry| entry.map(|entry| entry.path()))
        .collect::<io::Result<_>>()?;
    packages.retain(|path| {
        path.extension()
            .is_some_and(|extension| extension == EXTENSION)
    });
    packages.sort();
    let mut plugins: BTreeMap<String, Entry> = BTreeMap::new();
    for path in packages {
        let package = PluginPackage::open(&path, &ContainerLimits::PLUGIN)?;
        package.verify_signature(&publisher_key)?;
        add_release(&mut plugins, &path, &package.manifest, &source)?;
    }
    let mut catalogue = Catalogue {
        format: FORMAT,
        serial,
        generated,
        publisher: source.publisher,
        plugins: plugins.into_values().collect(),
    };
    for entry in &mut catalogue.plugins {
        entry
            .releases
            .sort_by(|left, right| right.version.cmp(&left.version));
    }
    let mut text = serde_json::to_string_pretty(&catalogue).map_err(io::Error::other)?;
    text.push('\n');
    let (_, skipped) = Catalogue::parse(text.as_bytes())?;
    skipped.into_result(())?;
    let signature = key.sign(text.as_bytes(), CATALOGUE)?;
    let path = folder.join(CATALOGUE);
    fs::write(&path, text)?;
    fs::write(folder.join(format!("{CATALOGUE}.minisig")), signature)?;
    Ok(path)
}

fn add_release(
    plugins: &mut BTreeMap<String, Entry>,
    path: &Path,
    manifest: &PluginManifest,
    source: &CatalogueSource,
) -> Result<(), Error> {
    let file = path
        .file_name()
        .map_or_else(String::new, |name| name.to_string_lossy().into_owned());
    let mut hash = Hashing::new(io::sink());
    io::copy(&mut File::open(path)?, &mut hash)?;
    let (_, digest, size) = hash.finish();
    let artifact = Artifact {
        target: manifest.target.clone(),
        url: source
            .url
            .replace("<id>", manifest.id.as_str())
            .replace("<version>", &manifest.version.to_string())
            .replace("<file>", &file),
        size,
        sha256: digest,
    };
    let entry = plugins
        .entry(manifest.id.to_string())
        .or_insert_with(|| Entry {
            id: manifest.id.clone(),
            name: manifest.name.clone(),
            summary: manifest.description.clone(),
            releases: Vec::new(),
        });
    if let Some(release) = entry
        .releases
        .iter_mut()
        .find(|release| release.version == manifest.version)
    {
        // Builds of one version for several platforms must describe the same thing.
        if release.host != manifest.host || release.plugins != manifest.plugins {
            return Err(Problems::one(
                "catalogue-source",
                file,
                "differs from the package of the same version for another platform",
            )
            .into());
        }
        release.artifacts.push(artifact);
        return Ok(());
    }
    let notes = source
        .notes
        .get(&format!("{} {}", manifest.id, manifest.version))
        .cloned()
        .unwrap_or_default();
    entry.releases.push(Release {
        version: manifest.version.clone(),
        protocol: manifest.protocol.clone(),
        notes,
        host: manifest.host.clone(),
        plugins: manifest.plugins.clone(),
        artifacts: vec![artifact],
    });
    Ok(())
}
