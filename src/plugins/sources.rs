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
}

/// The operator accepted `to` as the successor of `from`, for one source.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct KeyChange {
    source: String,
    from: PublisherKey,
    to: PublisherKey,
}

/// The last catalogue verified for a source.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Checked {
    serial: u64,
    /// Seconds since 1970.
    at: u64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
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
    pub source: String,
    pub key: PublisherKey,
    pub catalogue: Catalogue,
}

#[derive(Clone)]
pub struct Sources {
    folder: PathBuf,
    file: SourcesFile,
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
        "write a GitHub repository as owner/repo, or the https:// address of a catalogue.json",
    ))
}

/// A key as shown to people: the short ID to recognise it, the key to compare.
#[must_use]
pub fn show_key(key: &PublisherKey) -> String {
    let id = key.short_id();
    format!("{key} (key ID {})", id.as_deref().unwrap_or("unknown"))
}

impl Sources {
    pub fn load(folder: PathBuf) -> Result<Self> {
        let file = match files::read_bounded(&folder.join(FILE), MAX_FILE_BYTES) {
            Ok(bytes) => {
                let text = String::from_utf8(bytes).map_err(failed("sources.toml is damaged"))?;
                toml::from_str(&text).map_err(failed("sources.toml is damaged"))?
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => SourcesFile::default(),
            Err(error) => return Err(failed("sources.toml could not be read")(error)),
        };
        let official = OFFICIAL_KEYS
            .iter()
            .filter_map(|(key, revoked)| Some((key.parse().ok()?, *revoked)))
            .collect();
        Ok(Self {
            folder,
            file,
            official,
        })
    }

    fn save(&self, name: &str, content: &[u8]) -> Result<()> {
        files::Directory::open(&self.folder)
            .and_then(|folder| folder.write(name, content))
            .map_err(failed("The sources could not be saved"))
    }

    /// Save a changed copy first, so memory and disk never disagree.
    fn change(&mut self, change: impl FnOnce(&mut SourcesFile)) -> Result<()> {
        let mut file = self.file.clone();
        change(&mut file);
        let text = toml::to_string(&file).map_err(failed("The sources could not be saved"))?;
        self.save(FILE, text.as_bytes())?;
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
        self.all()
            .into_iter()
            .map(|(name, location, keys)| {
                let offer = self.offer(&name);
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

    /// Verified catalogues that were downloaded earlier.
    pub fn offers(&self) -> Vec<Offer> {
        self.names()
            .iter()
            .filter_map(|name| self.offer(name).ok())
            .collect()
    }

    fn offer(&self, name: &str) -> Result<Offer> {
        let (_, keys) = self.find(name)?;
        let file = self.folder.join(cache_name(name));
        let read = |path: PathBuf, max| {
            files::read_bounded(&path, max).map_err(|_unreadable| {
                refuse(NOT_FOUND, "not checked yet; run a check for updates")
            })
        };
        let bytes = read(file.clone(), MAX_CATALOGUE_BYTES)?;
        let signature = read(file.with_extension("json.minisig"), MAX_SIGNATURE_BYTES)?;
        let (key, catalogue) = verify(&bytes, &signature, &keys)?;
        Ok(Offer {
            source: name.to_owned(),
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
                "this RustHost build has no official signing key yet, so there are no official \
                 plugins to install",
            ));
        }
        keys.retain(|key| !self.is_revoked(key));
        if keys.is_empty() {
            return Err(match self.official_replacement() {
                Some((old, new)) if name == OFFICIAL => self.official_key_changed(old, new),
                _ => refuse(NOT_TRUSTED, "the key of this source is revoked"),
            });
        }
        Ok((catalogue_url(&location)?, keys))
    }

    /// Where to download the catalogue of a source.
    pub fn address(&self, name: &str) -> Result<String> {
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
                    "the catalogue has serial {}, older than {last} which was seen before",
                    catalogue.serial
                ),
            ));
        }
        let file = cache_name(name);
        self.save(&file, bytes)?;
        self.save(&format!("{file}.minisig"), signature)?;
        self.change(|file| {
            let checked = Checked {
                serial: catalogue.serial,
                at: now(),
            };
            file.checked.insert(name.to_owned(), checked);
            if name == OFFICIAL {
                file.official_key.get_or_insert(key);
            }
        })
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
        if name.is_empty() || name.len() > 200 || name.contains(char::is_control) {
            return Err(refuse(CONFLICT, "choose a shorter, printable name"));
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
        self.change(|file| {
            file.sources.push(Source {
                name,
                location,
                key,
            });
        })
    }

    /// Forget a source. Plugins installed from it stay.
    pub fn remove(&mut self, name: &str) -> Result<()> {
        self.custom(name)?;
        self.change(|file| {
            file.sources.retain(|source| source.name != name);
            file.checked.remove(name);
        })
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
                    "nothing was used from the official source yet, so there is no key to change",
                )
            })?
        };
        if current != *old {
            return Err(refuse(
                CONFLICT,
                format!("the key of {name} changed in the meantime; look at it again"),
            ));
        }
        if current == key {
            return Err(refuse(CONFLICT, format!("{name} uses this key already")));
        }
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
                source: name.to_owned(),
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
        self.file
            .official_key
            .as_ref()
            .is_none_or(|accepted| self.is_successor(Some(OFFICIAL), key, accepted))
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
        source: Option<&str>,
    ) -> Result<()> {
        let is_trusted = if let Some(source) = source {
            self.find(source)?.1.contains(key)
        } else {
            self.check_signer(id, key)?;
            self.trusted().any(|trusted| trusted == *key)
        };
        if is_trusted {
            return Ok(());
        }
        Err(refuse(
            NOT_TRUSTED,
            format!(
                "the key that signed {id} is not trusted any more; prepare the installation again"
            ),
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

    /// Whether the operator replaced `from` with `to` for what came from `source`,
    /// in one step or several. A local file has no source: its key alone says who
    /// published it. That `RustHost` knows both keys is not enough.
    pub fn is_successor(
        &self,
        source: Option<&str>,
        from: &PublisherKey,
        to: &PublisherKey,
    ) -> bool {
        let mut reached = BTreeSet::from([from]);
        loop {
            let before = reached.len();
            for change in &self.file.key_changes {
                let applies = source.is_none_or(|source| source == change.source);
                if applies && reached.contains(&change.from) {
                    reached.insert(&change.to);
                }
            }
            if reached.contains(to) {
                return true;
            }
            if reached.len() == before {
                return false;
            }
        }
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

/// Source names are free text, so the file is named after a digest.
fn cache_name(source: &str) -> String {
    let digest = sha256(source.as_bytes());
    format!("catalogue-{}.json", digest.get(..16).unwrap_or(&digest))
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_secs())
}

#[cfg(test)]
#[path = "../../tests/unit/plugins/sources.rs"]
mod tests;
