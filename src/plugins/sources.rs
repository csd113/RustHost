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
    signature::{PublisherKey, claimed_key_id},
};
use serde::{Deserialize, Serialize};

use super::{
    failure::{CONFLICT, NOT_FOUND, NOT_TRUSTED, Result, SOURCE_FAILED, failed, refuse},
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
const OFFICIAL_KEYS: &[(&str, bool)] = &[];

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Source {
    name: String,
    location: String,
    key: PublisherKey,
}

/// The operator accepted `to` as the successor of `from`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct KeyChange {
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

/// Active and revoked keys of the `RustHost` project.
fn official_keys(revoked: bool) -> impl Iterator<Item = PublisherKey> {
    OFFICIAL_KEYS
        .iter()
        .filter(move |(_, is_revoked)| *is_revoked == revoked)
        .filter_map(|(key, _)| key.parse().ok())
}

pub fn is_official(key: &PublisherKey) -> bool {
    official_keys(false).any(|official| official == *key)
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
        Ok(Self { folder, file })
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
            official_keys(false).collect(),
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
                    key: keys.first().cloned(),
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
        if keys.is_empty() {
            return Err(refuse(
                NOT_TRUSTED,
                "this RustHost build has no official signing key yet, so there are no official \
                 plugins to install",
            ));
        }
        keys.retain(|key| !self.is_revoked(key));
        if keys.is_empty() {
            return Err(refuse(NOT_TRUSTED, "the key of this source is revoked"));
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
        let (_, catalogue) = verify(bytes, signature, &keys)?;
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
        })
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

    /// Accept a new key for a source, and updates from it for plugins that were
    /// installed under the old key. Returns the old key.
    pub fn change_key(&mut self, name: &str, key: PublisherKey) -> Result<PublisherKey> {
        let old = self.custom(name)?.key.clone();
        if self.is_revoked(&key) {
            return Err(refuse(NOT_TRUSTED, "this key is revoked"));
        }
        self.change(|file| {
            for source in &mut file.sources {
                if source.name == name {
                    source.key = key.clone();
                }
            }
            file.key_changes.push(KeyChange {
                from: old.clone(),
                to: key,
            });
        })?;
        Ok(old)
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
        self.file.revoked.contains(key) || official_keys(true).any(|revoked| revoked == *key)
    }

    /// Every key that is trusted to sign packages.
    fn trusted(&self) -> impl Iterator<Item = PublisherKey> {
        official_keys(false)
            .chain(self.file.sources.iter().map(|source| source.key.clone()))
            .chain(self.file.trusted.iter().cloned())
            .filter(|key| !self.is_revoked(key))
    }

    /// Trusted and revoked keys with the short ID named in a signature. The ID
    /// only narrows the search; the signature decides.
    pub fn candidates(&self, short_id: &str) -> Vec<PublisherKey> {
        self.trusted()
            .chain(self.file.revoked.iter().cloned())
            .chain(official_keys(true))
            .filter(|key| key.short_id().as_deref() == Some(short_id))
            .collect()
    }

    /// Whether the operator, or a `RustHost` release, replaced `from` with `to`.
    pub fn is_successor(&self, from: &PublisherKey, to: &PublisherKey) -> bool {
        let official = |key: &PublisherKey| {
            official_keys(false)
                .chain(official_keys(true))
                .any(|k| k == *key)
        };
        if official(from) && is_official(to) {
            return true;
        }
        let mut reached = BTreeSet::from([from]);
        loop {
            let before = reached.len();
            for change in &self.file.key_changes {
                if reached.contains(&change.from) {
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
