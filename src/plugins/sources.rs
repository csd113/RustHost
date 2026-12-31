//! Catalogue sources, publisher keys and cached catalogues.

use std::{
    collections::{BTreeMap, BTreeSet},
    io,
    path::{Path, PathBuf},
    time::{SystemTime, UNIX_EPOCH},
};

use rusthost_package::{
    catalogue::{Catalogue, MAX_CATALOGUE_BYTES},
    container::sums::sha256,
    id::PackageId,
    signature::{PublisherKey, claimed_key_id},
};
use serde::{Deserialize, Serialize};

use super::{
    failure::{CONFLICT, NOT_FOUND, NOT_TRUSTED, Result, SOURCE_FAILED, failed, refuse},
    fetch::Fetcher,
    github,
};
use crate::storage::files;

const FILE: &str = "sources.toml";
const MAX_FILE_BYTES: u64 = 1024 * 1024;
const MAX_SIGNATURE_BYTES: u64 = 4096;

/// The only built-in source. Custom sources always require a publisher key.
pub const OFFICIAL: &str = "official";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Source {
    name: String,
    location: String,
    key: PublisherKey,
    /// Removing and re-adding even the same address starts a different source.
    instance: String,
}

/// A source's name is only a label. Its registration and location are part
/// of the provenance of downloads, key changes and grants.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SourceId {
    pub name: String,
    fingerprint: String,
}

impl SourceId {
    fn new(name: &str, location: &str, instance: &str) -> Self {
        Self {
            name: name.to_owned(),
            fingerprint: sha256(format!("{name}\0{location}\0{instance}").as_bytes()),
        }
    }

    pub(super) fn official() -> Self {
        Self::new(OFFICIAL, github::REPOSITORY, "")
    }

    pub(crate) fn is_official(&self) -> bool {
        self.name == OFFICIAL && *self == Self::official()
    }
}

/// The operator accepted `to` as the successor of `from`, for one source.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct KeyChange {
    source: SourceId,
    from: PublisherKey,
    to: PublisherKey,
}

/// The last catalogue verified for a source.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Checked {
    source: SourceId,
    key: Option<PublisherKey>,
    digest: String,
    signature: Option<String>,
    serial: u64,
    /// Seconds since 1970.
    at: u64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct SourcesFile {
    /// Publishers of local packages the operator trusts.
    trusted: BTreeSet<PublisherKey>,
    revoked: BTreeSet<PublisherKey>,
    key_changes: Vec<KeyChange>,
    sources: Vec<Source>,
    checked: BTreeMap<String, Checked>,
}

/// One source as shown to the operator.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SourceView {
    pub name: String,
    /// The address that is contacted.
    pub url: String,
    pub key: Option<PublisherKey>,
    pub serial: Option<u64>,
    /// When the cached catalogue was downloaded, in seconds since 1970.
    pub checked: Option<u64>,
    pub plugins: usize,
    /// Why the source cannot be used now.
    pub problem: Option<String>,
    /// A failed refresh does not invalidate a previously verified catalogue.
    pub refresh_error: Option<String>,
}

/// A verified catalogue and where it came from.
pub struct Offer {
    pub source: SourceId,
    pub key: Option<PublisherKey>,
    pub catalogue: Catalogue,
}

#[derive(Clone)]
pub struct Sources {
    folder: PathBuf,
    file: SourcesFile,
    /// The on-disk record from which this snapshot was opened.
    revision: Option<String>,
    /// Local to this process. Never write download errors into the trust file.
    refresh_errors: BTreeMap<String, String>,
    /// Let other consoles notice a check even when no version changed.
    pub(super) catalogue_revision: u64,
}

/// `owner/repo` on GitHub, or the full address of a `catalogue.json`.
pub fn catalogue_url(location: &str) -> Result<String> {
    let is_name = |part: &str| {
        !part.is_empty()
            && !part.starts_with('.')
            && part
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
    };
    if let Some((owner, repository)) = location.split_once('/')
        && is_name(owner)
        && is_name(repository)
    {
        return Ok(format!(
            "https://raw.githubusercontent.com/{owner}/{repository}/HEAD/catalogue/catalogue.json"
        ));
    }
    let plain = location.chars().all(|c| c.is_ascii_graphic());
    if location.starts_with("https://")
        && plain
        && Path::new(location)
            .extension()
            .is_some_and(|extension| extension.eq_ignore_ascii_case("json"))
    {
        return Ok(location.to_owned());
    }
    Err(refuse(
        SOURCE_FAILED,
        "enter a GitHub repository (owner/repo) or an HTTPS URL for catalogue.json",
    ))
}

fn valid_name(name: &str) -> bool {
    !name.is_empty() && name.len() <= 200 && !name.contains(char::is_control)
}

/// A key as shown to people: the short ID to recognise it, the key to compare.
#[must_use]
pub fn show_key(key: &PublisherKey) -> String {
    let id = key.short_id();
    format!("{key} (key ID {})", id.as_deref().unwrap_or("unknown"))
}

impl Sources {
    fn read(folder: &Path) -> Result<Option<Vec<u8>>> {
        files::check_dirs(folder, 2).map_err(failed("The plugin cache is not a directory"))?;
        match files::read_bounded(&folder.join(FILE), MAX_FILE_BYTES) {
            Ok(bytes) => Ok(Some(bytes)),
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(error) => Err(failed("sources.toml could not be read")(error)),
        }
    }

    pub fn load(folder: PathBuf) -> Result<Self> {
        let contents = Self::read(&folder)?;
        let revision = contents.as_deref().map(sha256);
        let file = match contents {
            Some(bytes) => {
                // A parser diagnostic can contain the original private line.
                let damaged = || refuse(SOURCE_FAILED, "sources.toml is damaged");
                let text = std::str::from_utf8(&bytes).map_err(|_invalid| damaged())?;
                let file: SourcesFile = toml::from_str(text).map_err(|_invalid| damaged())?;
                let mut names = BTreeSet::from([OFFICIAL]);
                if !file.trusted.is_disjoint(&file.revoked)
                    || file.sources.iter().any(|source| {
                        !names.insert(&source.name)
                            || !valid_name(&source.name)
                            || catalogue_url(&source.location).is_err()
                            || source.instance.len() != 32
                            || !source.instance.bytes().all(|byte| byte.is_ascii_hexdigit())
                    })
                {
                    return Err(damaged());
                }
                file
            }
            None => SourcesFile::default(),
        };
        Ok(Self {
            folder,
            file,
            revision,
            refresh_errors: BTreeMap::new(),
            catalogue_revision: 0,
        })
    }

    /// Do not use a stale snapshot after an external edit or a partial
    /// restore, or replace that file using stale in-memory trust decisions.
    pub(super) fn check_current(&self) -> Result<()> {
        if Self::read(&self.folder)?.as_deref().map(sha256) == self.revision {
            return Ok(());
        }
        Err(refuse(
            CONFLICT,
            "sources.toml changed on disk. Check it and restart RustHost",
        ))
    }

    fn save(&self, name: &str, content: &[u8]) -> Result<()> {
        files::check_dirs(&self.folder, 2)
            .map_err(failed("The plugin cache is not a directory"))?;
        let folder = files::Directory::open(&self.folder)
            .map_err(failed("The sources could not be saved"))?;
        self.check_current()?;
        folder
            .write(name, content)
            .map_err(failed("The sources could not be saved"))
    }

    /// Save a changed copy first, so memory and disk never disagree.
    fn change(&mut self, change: impl FnOnce(&mut SourcesFile)) -> Result<()> {
        let mut file = self.file.clone();
        change(&mut file);
        let text = toml::to_string(&file).map_err(failed("The sources could not be saved"))?;
        if u64::try_from(text.len()).unwrap_or(u64::MAX) > MAX_FILE_BYTES {
            return Err(refuse(SOURCE_FAILED, "sources.toml would be too large"));
        }
        self.save(FILE, text.as_bytes())?;
        self.revision = Some(sha256(text.as_bytes()));
        self.file = file;
        self.catalogue_revision = self.catalogue_revision.wrapping_add(1);
        Ok(())
    }

    pub fn names(&self) -> Vec<String> {
        std::iter::once(OFFICIAL.to_owned())
            .chain(self.file.sources.iter().map(|source| source.name.clone()))
            .collect()
    }

    pub fn views(&self) -> Vec<SourceView> {
        let current = self.check_current();
        self.names()
            .into_iter()
            .map(|name| {
                let custom = self.file.sources.iter().find(|source| source.name == name);
                let offer = current.clone().and_then(|()| self.cached(&name));
                let checked = self.file.checked.get(&name);
                SourceView {
                    url: custom
                        .and_then(|source| catalogue_url(&source.location).ok())
                        .unwrap_or_else(github::latest),
                    key: custom.map(|source| source.key.clone()),
                    serial: checked.map(|checked| checked.serial),
                    checked: checked.map(|checked| checked.at),
                    plugins: offer
                        .as_ref()
                        .map_or(0, |offer| offer.catalogue.plugins.len()),
                    problem: offer.err().map(|error| error.message),
                    refresh_error: self.refresh_errors.get(&name).cloned(),
                    name,
                }
            })
            .collect()
    }

    pub(super) fn is_stale(&self, name: &str) -> bool {
        self.refresh_errors.contains_key(name)
    }

    pub(super) fn refresh_failed(&mut self, source: &SourceId, message: &str) {
        if self.identity(&source.name).as_ref() == Ok(source) {
            self.catalogue_revision = self.catalogue_revision.wrapping_add(1);
            self.refresh_errors
                .insert(source.name.clone(), super::process::clean(message));
        }
    }

    pub fn identity(&self, name: &str) -> Result<SourceId> {
        if name == OFFICIAL {
            return Ok(SourceId::official());
        }
        let source = self.custom(name)?;
        Ok(SourceId::new(name, &source.location, &source.instance))
    }

    /// Verified catalogues that were downloaded earlier.
    pub fn offers(&self) -> Vec<Offer> {
        if self.check_current().is_err() {
            return Vec::new();
        }
        self.names()
            .iter()
            .filter_map(|name| self.cached(name).ok())
            .collect()
    }

    /// The browser must notice withdrawn or restored cache files even
    /// when the source records have not changed. None means the source
    /// file itself no longer matches the trusted snapshot.
    pub(super) fn usable_catalogues(&self) -> Option<Vec<String>> {
        self.check_current().ok()?;
        Some(
            self.file
                .checked
                .keys()
                .filter(|name| self.cached(name).is_ok())
                .cloned()
                .collect(),
        )
    }

    pub(super) fn offer(&self, name: &str) -> Result<Offer> {
        self.check_current()?;
        self.cached(name)
    }

    fn cached(&self, name: &str) -> Result<Offer> {
        let key = self.key(name)?;
        let source = self.identity(name)?;
        let stale = || {
            refuse(
                NOT_TRUSTED,
                "the cached catalogue does not match the accepted source. Check for updates",
            )
        };
        let checked =
            self.file.checked.get(name).ok_or_else(|| {
                refuse(NOT_FOUND, "no cached catalogue. Check for plugin updates")
            })?;
        if checked.source != source || checked.key.as_ref() != key {
            return Err(stale());
        }
        let file = self.folder.join(cache_name(checked));
        let read = |path: &Path, max| {
            files::read_bounded(path, max).map_err(|_unreadable| {
                refuse(NOT_FOUND, "no cached catalogue. Check for plugin updates")
            })
        };
        let bytes = read(&file, MAX_CATALOGUE_BYTES)?;
        if sha256(&bytes) != checked.digest {
            return Err(stale());
        }
        let catalogue = match (key, &checked.signature) {
            (Some(key), Some(digest)) => {
                let signature = read(&file.with_extension("json.minisig"), MAX_SIGNATURE_BYTES)?;
                if sha256(&signature) != *digest {
                    return Err(stale());
                }
                verify(&bytes, &signature, key)?
            }
            (None, None) => github::parse(&bytes)?,
            _ => return Err(stale()),
        };
        if catalogue.serial != checked.serial {
            return Err(stale());
        }
        Ok(Offer {
            source,
            key: key.cloned(),
            catalogue,
        })
    }

    fn key(&self, name: &str) -> Result<Option<&PublisherKey>> {
        if name == OFFICIAL {
            return Ok(None);
        }
        let key = &self.custom(name)?.key;
        if self.is_revoked(key) {
            return Err(refuse(
                NOT_TRUSTED,
                "this source’s signing key has been revoked",
            ));
        }
        Ok(Some(key))
    }

    pub fn address(&self, name: &str) -> Result<String> {
        self.check_current()?;
        if name == OFFICIAL {
            return Ok(github::latest());
        }
        self.key(name)?;
        catalogue_url(&self.custom(name)?.location)
    }

    /// Custom sources always authenticate both the catalogue and every package.
    pub fn accept(&mut self, name: &str, bytes: &[u8], signature: &[u8]) -> Result<()> {
        let key = self
            .key(name)?
            .ok_or_else(|| refuse(NOT_TRUSTED, "expected a custom source"))?;
        let catalogue = verify(bytes, signature, key)?;
        self.cache(name, bytes, Some(signature), &catalogue)
    }

    pub(super) fn accept_official(&mut self, release: &github::VerifiedCatalogue) -> Result<()> {
        self.cache(OFFICIAL, release.bytes(), None, &release.catalogue)
    }

    fn cache(
        &mut self,
        name: &str,
        bytes: &[u8],
        signature: Option<&[u8]>,
        catalogue: &Catalogue,
    ) -> Result<()> {
        let last = self.file.checked.get(name).map(|checked| checked.serial);
        if let Some(last) = last.filter(|last| catalogue.serial < *last) {
            return Err(refuse(
                NOT_TRUSTED,
                format!(
                    "the catalogue has serial {}, older than {last}. RustHost rejected the older catalogue",
                    catalogue.serial
                ),
            ));
        }
        let source = self.identity(name)?;
        let checked = Checked {
            source,
            key: self.key(name)?.cloned(),
            digest: sha256(bytes),
            signature: signature.map(sha256),
            serial: catalogue.serial,
            at: now(),
        };
        let previous = self.file.checked.get(name);
        if previous.is_some_and(|old| old.serial == checked.serial && old.digest != checked.digest)
        {
            return Err(refuse(
                NOT_TRUSTED,
                "the catalogue changed without a new serial",
            ));
        }
        // Each pair has its own filenames. Only the atomic source record
        // commits either file. A torn write cannot displace the last pair.
        let file = cache_name(&checked);
        let old = previous
            .filter(|old| old.source == checked.source)
            .map(cache_name);
        self.save(&file, bytes)?;
        if let Some(signature) = signature {
            self.save(&format!("{file}.minisig"), signature)?;
        }
        self.change(|file| {
            file.checked.insert(name.to_owned(), checked);
        })?;
        self.refresh_errors.remove(name);
        if let Some(previous) = old.filter(|old| old != &file) {
            self.discard_cache(&previous, signature.is_some());
        }
        Ok(())
    }

    fn discard_cache(&self, name: &str, signed: bool) {
        let file = self.folder.join(name);
        let signature = signed.then(|| file.with_extension("json.minisig"));
        for path in std::iter::once(file).chain(signature) {
            if let Err(error) = files::remove(&path) {
                log::warn!("An obsolete catalogue file could not be removed: {error}");
            }
        }
    }

    pub fn add(&mut self, name: Option<String>, location: String, key: PublisherKey) -> Result<()> {
        catalogue_url(&location)?;
        let name = name.unwrap_or_else(|| location.clone());
        if !valid_name(&name) {
            return Err(refuse(
                CONFLICT,
                "use a source name of at most 200 bytes with no control characters",
            ));
        }
        if self.names().contains(&name) {
            return Err(refuse(
                CONFLICT,
                format!("there is already a source named '{name}'"),
            ));
        }
        if self.is_revoked(&key) {
            return Err(refuse(NOT_TRUSTED, "this key is revoked"));
        }
        let instance = super::endpoint::random_name(16)
            .map_err(failed("The source could not be identified"))?;
        self.change(|file| {
            file.sources.push(Source {
                name,
                location,
                key,
                instance,
            });
        })
    }

    /// Forget a source. Plugins installed from it stay.
    pub fn remove(&mut self, name: &str) -> Result<()> {
        self.custom(name)?;
        let source = self.identity(name)?;
        let old = self
            .file
            .checked
            .get(name)
            .filter(|checked| checked.source == source)
            .map(cache_name);
        self.change(|file| {
            file.sources.retain(|source| source.name != name);
            file.checked.remove(name);
            file.key_changes.retain(|change| change.source.name != name);
        })?;
        self.refresh_errors.remove(name);
        if let Some(file) = old {
            self.discard_cache(&file, true);
        }
        Ok(())
    }

    fn custom(&self, name: &str) -> Result<&Source> {
        if name == OFFICIAL {
            return Err(refuse(
                CONFLICT,
                "the official source is part of RustHost and cannot be changed",
            ));
        }
        self.file
            .sources
            .iter()
            .find(|source| source.name == name)
            .ok_or_else(|| refuse(NOT_FOUND, format!("there is no source named '{name}'")))
    }

    /// Accept `key` instead of `old` for a source, and updates from it for plugins
    /// that were installed from there under the old key. A revoked old key stays
    /// revoked.
    ///
    /// # Errors
    /// Fails for the built-in source, a stale confirmation or a revoked key.
    pub fn change_key(&mut self, name: &str, old: &PublisherKey, key: PublisherKey) -> Result<()> {
        if self.is_revoked(&key) {
            return Err(refuse(NOT_TRUSTED, "this key is revoked"));
        }
        let current = self.custom(name)?.key.clone();
        if current != *old {
            return Err(refuse(
                CONFLICT,
                format!(
                    "the key for {name} changed during review. Verify the current key and try again"
                ),
            ));
        }
        if current == key {
            return Err(refuse(CONFLICT, format!("{name} already uses this key")));
        }
        let source = self.identity(name)?;
        self.change(|file| {
            for source in &mut file.sources {
                if source.name == name {
                    source.key = key.clone();
                }
            }
            file.key_changes.push(KeyChange {
                source,
                from: current,
                to: key,
            });
        })
    }

    pub fn revoke(&mut self, key: PublisherKey) -> Result<()> {
        self.change(|file| {
            file.trusted.remove(&key);
            file.revoked.insert(key);
        })
    }

    pub fn trust(&mut self, key: PublisherKey) -> Result<()> {
        if self.is_revoked(&key) {
            return Err(refuse(NOT_TRUSTED, "this key is revoked"));
        }
        self.change(|file| {
            file.trusted.insert(key);
        })
    }

    pub fn is_revoked(&self, key: &PublisherKey) -> bool {
        self.file.revoked.contains(key)
    }

    /// Check local package trust against the current revocation list.
    pub fn check_signer(&self, id: &PackageId, key: &PublisherKey) -> Result<()> {
        self.check_current()?;
        if self.is_revoked(key) {
            return Err(refuse(
                NOT_TRUSTED,
                format!("{id} is signed by a revoked key: {key}"),
            ));
        }
        Ok(())
    }

    /// Whether a package that was checked before is still acceptable: `source` is
    /// the catalogue it came from, or `None` for a local file.
    ///
    /// # Errors
    /// Fails if its key was revoked, replaced or removed in the meantime.
    pub fn recheck_signer(
        &self,
        id: &PackageId,
        key: &PublisherKey,
        source: Option<&SourceId>,
    ) -> Result<()> {
        let is_trusted = if let Some(source) = source {
            self.identity(&source.name)? == *source && self.key(&source.name)? == Some(key)
        } else {
            self.check_signer(id, key)?;
            self.trusted().any(|trusted| trusted == *key)
        };
        if is_trusted {
            return Ok(());
        }
        Err(refuse(
            NOT_TRUSTED,
            format!("the signing key for {id} is no longer trusted. Review the installation again"),
        ))
    }

    /// Every key that is trusted to sign packages.
    fn trusted(&self) -> impl Iterator<Item = PublisherKey> {
        self.file
            .sources
            .iter()
            .map(|source| source.key.clone())
            .chain(self.file.trusted.iter().cloned())
            .filter(|key| !self.is_revoked(key))
    }

    /// Trusted and revoked keys with the short ID named in a signature. The ID
    /// only narrows the search; the signature decides.
    pub fn candidates(&self, short_id: &str) -> Vec<PublisherKey> {
        self.trusted()
            .chain(self.file.revoked.iter().cloned())
            .filter(|key| key.short_id().as_deref() == Some(short_id))
            .collect()
    }

    /// One confirmation covers the named source and that exact pair. Files
    /// have no source and may use a confirmed pair, never a chain across sources.
    pub fn is_successor(
        &self,
        source: Option<&SourceId>,
        replacement: Option<&SourceId>,
        from: &PublisherKey,
        to: &PublisherKey,
    ) -> bool {
        from == to
            || self.file.key_changes.iter().any(|change| {
                change.from == *from
                    && change.to == *to
                    && source.is_none_or(|source| *source == change.source)
                    && replacement.is_none_or(|source| *source == change.source)
                    && self.identity(&change.source.name).as_ref() == Ok(&change.source)
            })
    }
}

/// Download a catalogue and its signature, without judging them.
pub async fn download(fetcher: &Fetcher, url: &str) -> Result<(Vec<u8>, Vec<u8>)> {
    let bytes = fetcher.read(url, MAX_CATALOGUE_BYTES).await?;
    let signature = fetcher
        .read(&format!("{url}.minisig"), MAX_SIGNATURE_BYTES)
        .await?;
    Ok((bytes, signature))
}

fn verify(bytes: &[u8], signature: &[u8], key: &PublisherKey) -> Result<Catalogue> {
    let signature = std::str::from_utf8(signature)
        .map_err(|_binary| refuse(NOT_TRUSTED, "the catalogue's signature is damaged"))?;
    let (catalogue, skipped) = Catalogue::verify(bytes, signature, key).map_err(|problem| {
        match claimed_key_id(signature) {
            Some(claimed) if Some(&claimed) != key.short_id().as_ref() => refuse(NOT_TRUSTED, format!(
                "the catalogue is signed with another key ({claimed}); if the publisher announced a new key, change the key of this source"
            )),
            _ => refuse(NOT_TRUSTED, problem.to_string()),
        }
    })?;
    for entry in &skipped {
        log::warn!("Catalogue entry ignored: {entry}");
    }
    Ok(catalogue)
}

/// No names or paths from a restored file are used as path components.
fn cache_name(checked: &Checked) -> String {
    let digest = sha256(
        format!(
            "{}\0{}\0{}",
            checked.source.fingerprint,
            checked.digest,
            checked.signature.as_deref().unwrap_or_default()
        )
        .as_bytes(),
    );
    format!("catalogue-{digest}.json")
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_secs())
}

#[cfg(test)]
#[path = "../../tests/unit/plugins/sources.rs"]
mod tests;
