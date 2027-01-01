//! Building plugin packages, and signing packages and catalogues.
//!
//! Only `rusthost-pack` and tests use this module. A `RustHost` server never
//! handles a private key.

use std::{
    collections::{BTreeMap, BTreeSet},
    fs::{self, File},
    io::{self, Read as _, Seek as _},
    path::{Path, PathBuf},
};

use serde::Deserialize;
use toml::{Table, Value};

use crate::{
    FORMAT,
    catalogue::{Artifact, CATALOGUE, Catalogue, Entry, MAX_CATALOGUE_BYTES, Publisher, Release},
    container::{
        ContainerLimits, Contents, Work,
        stage::Stage,
        sums::{Hashing, SIGNATURE, SUMS},
        tree::{Identity, Kind, Tree, open_regular},
        writer::{Input, archive_inputs, write_archive},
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
    let tree = Tree::open(source)?;
    let name = build
        .manifest
        .file_name()
        .ok_or_else(|| io::Error::other("missing manifest name"))?;
    let mut text = String::new();
    tree.file(Path::new(name))?
        .take(crate::MAX_MANIFEST_BYTES.saturating_add(1))
        .read_to_string(&mut text)?;
    if u64::try_from(text.len()).unwrap_or(u64::MAX) > crate::MAX_MANIFEST_BYTES {
        return Err(
            Problems::one("file-too-large", PLUGIN_MANIFEST, "manifest is too large").into(),
        );
    }
    if !crate::target::supported(build.target) {
        return Err(Problems::one(
            "manifest-value",
            "compatibility.target",
            "unsupported plugin target triple",
        )
        .into());
    }
    let text = manifest_for_target(&text, build.target)?;
    let manifest = PluginManifest::parse(&text)?;
    let mut files = all_files(&tree)?;
    files.insert(
        manifest.entry.path().to_owned(),
        binary_input(build.binary)?,
    );
    files.insert(PLUGIN_MANIFEST.to_owned(), Input::Bytes(text.into_bytes()));
    let name = format!(
        "{}-{}-{}.{EXTENSION}",
        manifest.id, manifest.version, manifest.target
    );
    crate::container::path::prepare_output(source, build.out, |relative| {
        relative.iter().next().is_some_and(|first| {
            crate::plugin::ROOT_FOLDERS
                .iter()
                .any(|name| first.eq_ignore_ascii_case(name))
        })
    })?;
    let path = build.out.join(name);
    let staged = Stage::new(&path)?;
    write_archive(staged.file()?, files, None, &mut Work::unwatched())?;
    let contents = Contents::archive(staged.file()?, &ContainerLimits::PLUGIN)?;
    let digest = PluginPackage::check(contents, &mut Work::unwatched())?.digest();
    staged.publish(&path)?;
    Ok((path, digest))
}

/// Add or replace the signature of a package of either kind. Its digest does
/// not change.
///
/// # Errors
/// Fails if the package is not valid or cannot be replaced.
pub fn sign_package(path: &Path, key: &SigningKey) -> Result<String, Error> {
    let open = |file: &File| {
        Package::read(
            |limits| Contents::archive(file.try_clone()?, limits),
            &ContainerLimits::APP,
            &ContainerLimits::PLUGIN,
            &mut Work::unwatched(),
        )
    };
    let original = open_regular(path)?;
    let before = Revision::read(&original)?;
    let package = open(&original)?;
    let digest = package.digest();
    let signature = key.sign(package.signed_bytes(), SUMS)?;
    let files = archive_inputs(match package {
        Package::App(app) => app.contents,
        Package::Plugin(plugin) => plugin.contents,
    })?;
    let stage = Stage::new(path)?;
    write_archive(
        stage.file()?,
        files,
        Some(signature),
        &mut Work::unwatched(),
    )?;
    let signed = open(&stage.file()?)?;
    signed.verify_signature(&key.public()?)?;
    if signed.digest() != digest || Revision::read(&open_regular(path)?)? != before {
        return Err(io::Error::other("the package changed while signing").into());
    }
    stage.publish(path)?;
    Ok(digest)
}

/// Set the target, and give programs their Windows extension.
fn manifest_for_target(text: &str, target: &str) -> Result<String, Error> {
    let mut table: Table = text.parse().map_err(|error: toml::de::Error| {
        Problems::one("manifest-syntax", PLUGIN_MANIFEST, error.to_string())
    })?;
    if let Some(Value::Table(compatibility)) = table.get_mut("compatibility") {
        if let Some(Value::String(declared)) = compatibility.get("target")
            && declared != target
            && [declared.as_str(), target].contains(&crate::manifest::COMPONENT_TARGET)
        {
            return Err(Problems::one(
                "target-mismatch",
                "compatibility.target",
                "cannot change between native and portable targets",
            )
            .into());
        }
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

/// The opened file is kept alive while its name is being checked.
#[derive(PartialEq, Eq)]
struct Revision {
    id: Identity,
    size: u64,
    modified: std::time::SystemTime,
    #[cfg(unix)]
    changed: (i64, i64),
}

impl Revision {
    fn read(file: &File) -> io::Result<Self> {
        #[cfg(unix)]
        use std::os::unix::fs::MetadataExt as _;
        let metadata = file.metadata()?;
        Ok(Self {
            id: Identity::of(file)?,
            size: metadata.len(),
            modified: metadata.modified()?,
            #[cfg(unix)]
            changed: (metadata.ctime(), metadata.ctime_nsec()),
        })
    }
}

fn binary_input(path: &Path) -> io::Result<Input> {
    let file = open_regular(path)?;
    let size = file.metadata()?.len();
    Ok(Input::Binary { file, size })
}

/// Only include the plugin source locations. Enforce the package file
/// count as entries arrive, before staging or compressing anything.
fn all_files(source: &Tree) -> Result<BTreeMap<String, Input>, Error> {
    let mut files = BTreeMap::new();
    let mut waiting = vec![String::new()];
    while let Some(prefix) = waiting.pop() {
        source.visit(Path::new(&prefix), |leaf, kind, size| {
            if leaf.starts_with('.') && leaf != ".well-known" {
                return Ok(());
            }
            let name = format!("{prefix}{leaf}");
            let directory = format!("{name}/");
            if !is_known_place(&name) && !is_known_place(&directory) {
                return Ok(());
            }
            if let Some(problem) = crate::container::path::problem(&name) {
                return Err(io::Error::other(problem).into());
            }
            match kind {
                Kind::Directory if is_known_place(&directory) => waiting.push(directory),
                Kind::File
                    if is_known_place(&name) && !matches!(name.as_str(), SUMS | SIGNATURE) =>
                {
                    let input = Input::source(source, &name, size)?;
                    files.insert(name, input);
                    crate::container::check_file_count(files.len(), ContainerLimits::PLUGIN.files)?;
                }
                Kind::Other => {
                    return Err(io::Error::other(
                        "package inputs must be regular files and directories without links",
                    )
                    .into());
                }
                Kind::Directory | Kind::File => {}
            }
            Ok(())
        })?;
    }
    Ok(files)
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
    let tree = Tree::open(folder)?;
    // Cooperating builders serialize on the existing input, never on a
    // predictable adjacent temporary file.
    let lock = tree.file(Path::new(CATALOGUE_SOURCE))?;
    lock.try_lock().map_err(io::Error::from)?;
    let mut text = String::new();
    (&lock)
        .take(MAX_CATALOGUE_BYTES.saturating_add(1))
        .read_to_string(&mut text)?;
    if u64::try_from(text.len()).unwrap_or(u64::MAX) > MAX_CATALOGUE_BYTES {
        return Err(Problems::one(
            "file-too-large",
            CATALOGUE_SOURCE,
            "catalogue source is too large",
        )
        .into());
    }
    let source: CatalogueSource = toml::from_str(&text)
        .map_err(|error| Problems::one("catalogue-source", CATALOGUE_SOURCE, error.to_string()))?;
    let publisher_key = key.public()?;
    let mut packages = Vec::new();
    tree.visit(Path::new(""), |name, kind, _size| {
        if Path::new(name)
            .extension()
            .is_some_and(|extension| extension == EXTENSION)
        {
            if kind != Kind::File {
                return Err(
                    io::Error::other("only regular package files belong in a catalogue").into(),
                );
            }
            packages.push(name.to_owned());
        }
        Ok(())
    })?;
    packages.sort();
    let mut plugins = BTreeMap::new();
    for name in packages {
        add_release(&mut plugins, &tree, &name, &publisher_key, &source)?;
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
            .sort_by(|left, right| right.version.cmp_precedence(&left.version));
    }
    let mut text = serde_json::to_string_pretty(&catalogue).map_err(io::Error::other)?;
    text.push('\n');
    if u64::try_from(text.len()).unwrap_or(u64::MAX) > MAX_CATALOGUE_BYTES {
        return Err(Problems::one("file-too-large", CATALOGUE, "catalogue is too large").into());
    }
    let signature = key.sign(text.as_bytes(), CATALOGUE)?;
    let (_, skipped) = Catalogue::verify(text.as_bytes(), &signature, &publisher_key)?;
    skipped.into_result(())?;
    let path = folder.join(CATALOGUE);
    let signature_file = format!("{CATALOGUE}.minisig");
    let sidecar = folder.join(&signature_file);
    let catalogue = Stage::written(&path, text.as_bytes())?;
    let signed = Stage::written(&sidecar, signature.as_bytes())?;
    if tree.identity()? != Tree::open(folder)?.identity()? {
        return Err(io::Error::other("the catalogue folder changed").into());
    }
    // Preflight both names. Never truncate a symlink or a hard-linked neighbour.
    let existing = |name: &Path| match tree.file(name) {
        Ok(file) => Identity::of(&file).map(Some),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error),
    };
    existing(Path::new(CATALOGUE))?;
    let previous = existing(Path::new(&signature_file))?;
    catalogue.publish_pair(&path, &signed, &sidecar, previous.as_ref())?;
    drop(lock);
    Ok(path)
}

fn add_release(
    plugins: &mut BTreeMap<String, Entry>,
    tree: &Tree,
    file: &str,
    key: &PublisherKey,
    source: &CatalogueSource,
) -> Result<(), Error> {
    let path = Path::new(file);
    let mut handle = tree.file(path)?;
    let before = Revision::read(&handle)?;
    let contents = Contents::archive(handle.try_clone()?, &ContainerLimits::PLUGIN)?;
    let package = PluginPackage::check(contents, &mut Work::unwatched())?;
    package.verify_signature(key)?;
    let manifest = &package.manifest;
    handle.rewind()?;
    let mut hash = Hashing::new(io::sink());
    let read = io::copy(&mut handle.take(before.size), &mut hash)?;
    if read != before.size || Revision::read(&tree.file(path)?)? != before {
        return Err(io::Error::other("an archive changed during catalogue generation").into());
    }
    let (_, digest, size) = hash.finish();
    let artifact = Artifact {
        target: manifest.target.clone(),
        url: source
            .url
            .replace("<id>", manifest.id.as_str())
            .replace("<version>", &manifest.version.to_string())
            .replace("<file>", file),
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
        if release.host != manifest.host
            || release.plugins != manifest.plugins
            || BTreeSet::from_iter(&release.protocol) != BTreeSet::from_iter(&manifest.protocol)
        {
            return Err(Problems::one(
                "catalogue-source",
                file,
                "differs from the package of the same version for another platform",
            )
            .into());
        }
        if release.artifacts.iter().any(|other| {
            other.target == artifact.target
                || [other.target.as_str(), artifact.target.as_str()]
                    .contains(&crate::manifest::COMPONENT_TARGET)
        }) {
            return Err(Problems::one(
                "catalogue-source",
                file,
                "duplicate build for this version and target or mixed native and portable builds",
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
