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
    failure::{CONFLICT, CallError, NOT_FOUND, NOT_TRUSTED, Result, SOURCE_FAILED, failed, refuse},
    fetch::Fetcher,
};
use crate::storage::files;

const FILE: &str = "sources.toml";
const MAX_FILE_BYTES: u64 = 1024 * 1024;
const MAX_SIGNATURE_BYTES: u64 = 4096;

/// The one source every installation has. It is a location and its keys, never
/// a list of plugins.
pub const OFFICIAL: &str = "official";
const OFFICIAL_LOCATION: &str = "csd113/RustHost-Plugins";
/// Minisign public keys of the `RustHost` project, newest first, each with
/// whether it was revoked. Empty until the project has a production key.
///
/// Knowing a key is not a permission to change to it: see
/// [`Sources::official_key_changed`].
const OFFICIAL_KEYS: &[(&str, bool)] = &[];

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

    fn official() -> Self {
        Self::new(OFFICIAL, OFFICIAL_LOCATION, "")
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
    key: PublisherKey,
    digest: String,
    signature: String,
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
    /// The key of the official source that this installation accepts. Settled by
    /// the first use, and changed only by the operator.
    official_key: Option<PublisherKey>,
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
    /// A newer key that this `RustHost` version knows for the source. It counts
    /// only after the operator confirmed the change.
    pub replacement: Option<PublisherKey>,
    pub serial: Option<u64>,
    /// When the cached catalogue was downloaded, in seconds since 1970.
    pub checked: Option<u64>,
    pub plugins: usize,
    /// Why the source cannot be used now.
    pub problem: Option<String>,
}

/// A verified catalogue and where it came from.
pub struct Offer {
    pub source: SourceId,
    pub key: PublisherKey,
    pub catalogue: Catalogue,
}

#[derive(Clone)]
pub struct Sources {
    folder: PathBuf,
    file: SourcesFile,
    /// The on-disk record from which this snapshot was opened.
    revision: Option<String>,
    /// [`OFFICIAL_KEYS`], which tests replace by throwaway keys.
    official: Vec<(PublisherKey, bool)>,
}

/// `owner/repo` on GitHub, or the full address of a `catalogue.json`.
fn catalogue_url(location: &str) -> Result<String> {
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
        let official = OFFICIAL_KEYS
            .iter()
            .filter_map(|(key, revoked)| Some((key.parse().ok()?, *revoked)))
            .collect();
        Ok(Self {
            folder,
            file,
            revision,
            official,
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
        Ok(())
    }

    /// Name, location and keys of every source. The official one comes first.
    fn all(&self) -> Vec<(String, String, Vec<PublisherKey>)> {
        let official = (
            OFFICIAL.to_owned(),
            OFFICIAL_LOCATION.to_owned(),
            self.accepted_official_keys(),
        );
        std::iter::once(official)
            .chain(self.file.sources.iter().map(|source| {
                (
                    source.name.clone(),
                    source.location.clone(),
                    vec![source.key.clone()],
                )
            }))
            .collect()
    }

    pub fn names(&self) -> Vec<String> {
        self.all().into_iter().map(|(name, _, _)| name).collect()
    }

    pub fn views(&self) -> Vec<SourceView> {
        let current = self.check_current();
        self.all()
            .into_iter()
            .map(|(name, location, keys)| {
                let offer = current.clone().and_then(|()| self.cached(&name));
                let checked = self.file.checked.get(&name);
                SourceView {
                    url: catalogue_url(&location).unwrap_or(location),
                    key: self.current_key(&name, &keys),
                    replacement: self
                        .official_replacement()
                        .filter(|_| name == OFFICIAL)
                        .map(|(_, new)| new.clone()),
                    serial: checked.map(|checked| checked.serial),
                    checked: checked.map(|checked| checked.at),
                    plugins: offer
                        .as_ref()
                        .map_or(0, |offer| offer.catalogue.plugins.len()),
                    problem: offer.err().map(|error| error.message),
                    name,
                }
            })
            .collect()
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

    pub(super) fn offer(&self, name: &str) -> Result<Offer> {
        self.check_current()?;
        self.cached(name)
    }

    fn cached(&self, name: &str) -> Result<Offer> {
        let (_, keys) = self.find(name)?;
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
        if checked.source != source
            || !keys.contains(&checked.key)
            || self.current_key(name, &keys).as_ref() != Some(&checked.key)
        {
            return Err(stale());
        }
        let file = self.folder.join(cache_name(checked));
        let read = |path: PathBuf, max| {
            files::read_bounded(&path, max).map_err(|_unreadable| {
                refuse(NOT_FOUND, "no cached catalogue. Check for plugin updates")
            })
        };
        let bytes = read(file.clone(), MAX_CATALOGUE_BYTES)?;
        let signature = read(file.with_extension("json.minisig"), MAX_SIGNATURE_BYTES)?;
        if sha256(&bytes) != checked.digest || sha256(&signature) != checked.signature {
            return Err(stale());
        }
        let (key, catalogue) = verify(&bytes, &signature, std::slice::from_ref(&checked.key))?;
        if catalogue.serial != checked.serial {
            return Err(stale());
        }
        Ok(Offer {
            source,
            key,
            catalogue,
        })
    }

    /// The address and the usable keys of a source.
    ///
    /// # Errors
    /// Fails if it is unknown or has no key that is still trusted.
    fn find(&self, name: &str) -> Result<(String, Vec<PublisherKey>)> {
        let (_, location, mut keys) = self
            .all()
            .into_iter()
            .find(|(known, _, _)| known == name)
            .ok_or_else(|| refuse(NOT_FOUND, format!("there is no source named '{name}'")))?;
        if name == OFFICIAL && self.official.is_empty() {
            return Err(refuse(
                NOT_TRUSTED,
                "this build has no official signing key yet. RustHost can’t install plugins \
                 from the official source",
            ));
        }
        keys.retain(|key| !self.is_revoked(key));
        if keys.is_empty() {
            return Err(match self.official_replacement() {
                Some((old, new)) if name == OFFICIAL => self.official_key_changed(old, new),
                _ => refuse(NOT_TRUSTED, "this source’s signing key has been revoked"),
            });
        }
        Ok((catalogue_url(&location)?, keys))
    }

    /// Where to download the catalogue of a source.
    pub fn address(&self, name: &str) -> Result<String> {
        self.check_current()?;
        self.find(name).map(|(url, _)| url)
    }

    /// Verify a downloaded catalogue and keep it. The last good copy stays if
    /// anything is wrong.
    pub fn accept(&mut self, name: &str, bytes: &[u8], signature: &[u8]) -> Result<()> {
        let (_, keys) = self.find(name)?;
        let (key, catalogue) = verify(bytes, signature, &keys)
            .map_err(|error| self.explain_new_official_key(name, bytes, signature, error))?;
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
        if name == OFFICIAL
            && self
                .file
                .official_key
                .as_ref()
                .is_some_and(|current| *current != key)
        {
            return Err(refuse(
                NOT_TRUSTED,
                "the catalogue must use the current official key",
            ));
        }
        let checked = Checked {
            source,
            key: key.clone(),
            digest: sha256(bytes),
            signature: sha256(signature),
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
        self.save(&format!("{file}.minisig"), signature)?;
        self.change(|file| {
            file.checked.insert(name.to_owned(), checked);
            if name == OFFICIAL {
                file.official_key.get_or_insert(key);
            }
        })?;
        if let Some(previous) = old.filter(|old| old != &file) {
            self.discard_cache(&previous);
        }
        Ok(())
    }

    fn discard_cache(&self, name: &str) {
        for path in [
            self.folder.join(name),
            self.folder.join(format!("{name}.minisig")),
        ] {
            if let Err(error) = files::remove(&path) {
                log::warn!("An obsolete catalogue file could not be removed: {error}");
            }
        }
    }

    /// The official key of the first package that is installed is the accepted one
    /// from then on, as with the first catalogue.
    pub fn settle_official(&mut self, key: &PublisherKey) -> Result<()> {
        if self.file.official_key.is_some() || !self.is_official(key) {
            return Ok(());
        }
        self.change(|file| file.official_key = Some(key.clone()))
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
        if let Some(file) = old {
            self.discard_cache(&file);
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
    /// Fails if the operator did not see the key that is used now, if the new one
    /// is revoked, and for the official source if this build does not know it.
    pub fn change_key(&mut self, name: &str, old: &PublisherKey, key: PublisherKey) -> Result<()> {
        if self.is_revoked(&key) {
            return Err(refuse(NOT_TRUSTED, "this key is revoked"));
        }
        let current = if name != OFFICIAL {
            self.custom(name)?.key.clone()
        } else if !self.is_official(&key) {
            return Err(refuse(
                NOT_TRUSTED,
                "the official source only accepts keys that are part of RustHost; a new one \
                 arrives with a RustHost update",
            ));
        } else {
            self.file.official_key.clone().ok_or_else(|| {
                refuse(
                    CONFLICT,
                    "no key has been accepted for the official source yet",
                )
            })?
        };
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
            if name == OFFICIAL {
                file.official_key = Some(key.clone());
            }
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
        self.file.revoked.contains(key) || self.official.contains(&(key.clone(), true))
    }

    /// Whether this build knows `key` as one of the project's, and not as revoked.
    pub fn is_official(&self, key: &PublisherKey) -> bool {
        self.official.contains(&(key.clone(), false))
    }

    /// Whether `key` was ever one of the project's.
    pub fn was_official(&self, key: &PublisherKey) -> bool {
        self.official.iter().any(|(known, _)| known == key)
    }

    fn official_keys(&self) -> impl Iterator<Item = &PublisherKey> {
        let active = self.official.iter().filter(|(_, revoked)| !revoked);
        active.map(|(key, _)| key)
    }

    /// Official keys that count here: any that this build trusts until the first
    /// use, then the accepted one and those it replaced.
    fn accepted_official_keys(&self) -> Vec<PublisherKey> {
        self.official_keys()
            .filter(|key| self.is_accepted_official(key))
            .cloned()
            .collect()
    }

    fn is_accepted_official(&self, key: &PublisherKey) -> bool {
        self.file.official_key.as_ref().is_none_or(|accepted| {
            self.is_successor(Some(&SourceId::official()), None, key, accepted)
        })
    }

    /// The key a source uses now, even if it is not trusted any more.
    fn current_key(&self, name: &str, keys: &[PublisherKey]) -> Option<PublisherKey> {
        let settled = self.file.official_key.as_ref();
        settled
            .filter(|_| name == OFFICIAL)
            .or_else(|| keys.first())
            .cloned()
    }

    /// The accepted official key and the newest one of this build, if the
    /// operator has not accepted that one yet.
    fn official_replacement(&self) -> Option<(&PublisherKey, &PublisherKey)> {
        let old = self.file.official_key.as_ref()?;
        let new = self.official_keys().find(|key| !self.is_revoked(key))?;
        (!self.is_accepted_official(new)).then_some((old, new))
    }

    /// Why nothing is accepted from an official key that is not the accepted one.
    fn official_key_changed(&self, old: &PublisherKey, new: &PublisherKey) -> CallError {
        // The newest comes first. Nobody is asked to go back to an earlier one.
        let is_earlier = self
            .official_keys()
            .skip_while(|key| *key != old)
            .any(|key| key == new);
        if is_earlier && !self.is_revoked(old) {
            return refuse(
                NOT_TRUSTED,
                format!(
                    "this is signed with an earlier key of the RustHost project, which this \
                     installation never accepted; nothing was installed\n\
                     Accepted key: {}\n\
                     Signed with:  {}\n\
                     Get the current package instead",
                    show_key(old),
                    show_key(new)
                ),
            );
        }
        let revoked = if self.is_revoked(old) {
            ", which is revoked"
        } else {
            ""
        };
        refuse(
            NOT_TRUSTED,
            format!(
                "the RustHost project signs with another key now, and you have not accepted it\n\
                 Accepted key: {}{revoked}\n\
                 New key:      {}\n\
                 Nothing is installed or updated with the new key before you confirm the change; \
                 installed plugins keep running. Compare the key with the project's notice, then \
                 run: rusthost-engine source change-key {OFFICIAL} --key {new}",
                show_key(old),
                show_key(new)
            ),
        )
    }

    /// Say so if a catalogue is signed with an official key that is new here.
    fn explain_new_official_key(
        &self,
        name: &str,
        bytes: &[u8],
        signature: &[u8],
        error: CallError,
    ) -> CallError {
        let signer = self
            .official_keys()
            .filter(|_| name == OFFICIAL)
            .filter(|key| !self.is_revoked(key))
            .find(|key| verify(bytes, signature, &[(*key).clone()]).is_ok());
        match (&self.file.official_key, signer) {
            (Some(old), Some(new)) => self.official_key_changed(old, new),
            _ => error,
        }
    }

    /// Whether a package signed by `key` may be installed at all.
    ///
    /// # Errors
    /// Refuses a revoked key, and an official one that the operator did not accept
    /// in place of the one used so far.
    pub fn check_signer(&self, id: &PackageId, key: &PublisherKey) -> Result<()> {
        self.check_current()?;
        if self.is_revoked(key) {
            return Err(refuse(
                NOT_TRUSTED,
                format!("{id} is signed by a revoked key: {key}"),
            ));
        }
        match &self.file.official_key {
            Some(old) if self.is_official(key) && !self.is_accepted_official(key) => {
                Err(self.official_key_changed(old, key))
            }
            _ => Ok(()),
        }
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
            self.identity(&source.name)? == *source && self.find(&source.name)?.1.contains(key)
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
        self.official_keys()
            .cloned()
            .chain(self.file.sources.iter().map(|source| source.key.clone()))
            .chain(self.file.trusted.iter().cloned())
            .filter(|key| !self.is_revoked(key))
    }

    /// Trusted and revoked keys with the short ID named in a signature. The ID
    /// only narrows the search; the signature decides.
    pub fn candidates(&self, short_id: &str) -> Vec<PublisherKey> {
        self.trusted()
            .chain(self.file.revoked.iter().cloned())
            .chain(self.official.iter().map(|(key, _)| key.clone()))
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

fn verify(
    bytes: &[u8],
    signature: &[u8],
    keys: &[PublisherKey],
) -> Result<(PublisherKey, Catalogue)> {
    let signature = std::str::from_utf8(signature)
        .map_err(|_binary| refuse(NOT_TRUSTED, "the catalogue's signature is damaged"))?;
    let mut problem = None;
    for key in keys {
        match Catalogue::verify(bytes, signature, key) {
            Ok((catalogue, skipped)) => {
                for entry in &skipped {
                    log::warn!("Catalogue entry ignored: {entry}");
                }
                return Ok((key.clone(), catalogue));
            }
            Err(found) => problem = Some(found),
        }
    }
    let claimed = claimed_key_id(signature);
    let known = keys.iter().any(|key| key.short_id() == claimed);
    Err(refuse(
        NOT_TRUSTED,
        match (problem, claimed) {
            (_, Some(claimed)) if !known => format!(
                "the catalogue is signed with another key ({claimed}); if the publisher \
                 announced a new key, change the key of this source"
            ),
            (Some(problem), _) => problem.to_string(),
            (None, _) => "the catalogue has no usable key".to_owned(),
        },
    ))
}

/// No names or paths from a restored file are used as path components.
fn cache_name(checked: &Checked) -> String {
    let digest = sha256(
        format!(
            "{}\0{}\0{}",
            checked.source.fingerprint, checked.digest, checked.signature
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
