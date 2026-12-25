//! `runtime/app/deployment.toml`: whether an application was activated, and
//! what the operator approved.
//!
//! Without the file the site is static. A file that cannot be read never means
//! static: it may stand for an application whose private files must not be
//! served.

use std::{
    collections::{BTreeMap, BTreeSet},
    io,
    path::{Path, PathBuf},
};

use rusthost_package::{
    Version, VersionReq,
    id::{OperationId, PackageId},
    manifest::app::{AppCapability, AppManifest},
    signature::PublisherKey,
};
use serde::{Deserialize, Serialize};

use crate::{
    plugins::failure::{Result, code, failed, refuse},
    storage::{files, layout, private_dir::restrict_to_owner},
};

const RECORD: &str = "deployment.toml";
const JOURNAL: &str = "journal.toml";
const MAX_BYTES: u64 = 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum State {
    /// The operator asked for an application, and approved nothing yet.
    Requested,
    Active,
    /// Approved, but the last attempt to run it failed.
    Unavailable,
}

/// Operations of one plugin that the application may call.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PluginGrant {
    pub version: VersionReq,
    pub operations: BTreeSet<OperationId>,
    /// `None` for an unsigned plugin.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub publisher: Option<PublisherKey>,
}

/// What the manifest asked for when the operator approved it. A manifest that
/// asks for more needs a new approval.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Declaration {
    pub capabilities: BTreeSet<AppCapability>,
    #[serde(default)]
    pub plugins: BTreeMap<PackageId, DeclaredPlugin>,
    /// Routes without protection against requests from other sites.
    #[serde(default)]
    pub cross_origin: BTreeSet<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeclaredPlugin {
    pub version: VersionReq,
    pub operations: BTreeSet<OperationId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub publisher: Option<String>,
}

impl Declaration {
    pub fn of(manifest: &AppManifest) -> Self {
        Self {
            capabilities: manifest
                .capabilities
                .iter()
                .map(|request| request.capability)
                .collect(),
            plugins: manifest
                .plugins
                .iter()
                .map(|need| {
                    let declared = DeclaredPlugin {
                        version: need.version.clone(),
                        operations: need.operations.iter().cloned().collect(),
                        publisher: need.publisher.clone(),
                    };
                    (need.id.clone(), declared)
                })
                .collect(),
            cross_origin: manifest
                .routes
                .iter()
                .filter(|route| route.cross_origin)
                .map(|route| route.name.clone())
                .collect(),
        }
    }

    /// Whether the operator has seen everything that `wanted` asks for.
    pub fn covers(&self, wanted: &Self) -> bool {
        let plugin_seen = |(id, wanted): (&PackageId, &DeclaredPlugin)| {
            self.plugins.get(id).is_some_and(|seen| {
                seen.version == wanted.version
                    && seen.publisher == wanted.publisher
                    && wanted.operations.is_subset(&seen.operations)
            })
        };
        wanted.capabilities.is_subset(&self.capabilities)
            && wanted.cross_origin.is_subset(&self.cross_origin)
            && wanted.plugins.iter().all(plugin_seen)
    }
}

/// The package that installed an application.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FromPackage {
    pub digest: String,
    /// `None` for an unsigned package.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub publisher: Option<PublisherKey>,
}

/// An application that the operator approved.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Approved {
    pub id: PackageId,
    pub version: Version,
    /// The number of its last applied migration.
    pub schema: u32,
    /// `None` for an application that was unpacked by hand.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub package: Option<FromPackage>,
    /// Granted capabilities. A declared one that is missing here was declined.
    pub capabilities: BTreeSet<AppCapability>,
    #[serde(default)]
    pub plugins: BTreeMap<PackageId, PluginGrant>,
    pub declaration: Declaration,
}

impl Approved {
    pub fn publisher(&self) -> Option<&PublisherKey> {
        self.package.as_ref()?.publisher.as_ref()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Deployment {
    pub state: State,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub app: Option<Approved>,
}

/// Written before anything changes, so that an interrupted activation or removal
/// can be undone.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Journal {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub data: Option<DataStep>,
    /// Set if the code in `site/` is replaced.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub site: Option<SiteStep>,
    /// What the record says once the change is complete: nothing after a removal.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub new: Option<Deployment>,
}

/// A change below `app-data/<id>/`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DataStep {
    pub id: PackageId,
    /// The text of `owner.toml` from before.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner: Option<String>,
    /// Whether there was a database, if this one is created or migrated.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub had_database: Option<bool>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SiteStep {
    pub old: OldCode,
    /// Name of the folder in `runtime/app/removed/` for the operator's files.
    pub aside: String,
    /// The package that was found in `site/`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dropped: Option<Dropped>,
}

/// What was in `site/` before.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum OldCode {
    Placeholder,
    /// An application that was unpacked by hand.
    Folder,
    /// The package with this digest.
    Package(String),
}

impl OldCode {
    pub fn of(app: Option<&Approved>) -> Self {
        match app.map(|app| app.package.as_ref()) {
            None => Self::Placeholder,
            Some(None) => Self::Folder,
            Some(Some(package)) => Self::Package(package.digest.clone()),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Dropped {
    pub name: String,
    /// Its name in `runtime/app/imported/`.
    pub kept_as: String,
}

impl Journal {
    /// Whether the change had reached its commit point. Only
    /// [`Records::commit`] changes the answer: see [`Records::save`].
    fn is_committed(&self, record: Option<&Deployment>) -> bool {
        match (&self.new, record) {
            (None, None) => true,
            // Only the commit writes an application whose code is replaced. That
            // it could not run later does not take that back.
            (Some(new), Some(record)) if self.site.is_some() => new.app == record.app,
            (Some(new), Some(record)) => new == record,
            _ => false,
        }
    }
}

pub struct Records {
    folder: PathBuf,
}

impl Records {
    pub fn new(data_dir: &Path) -> Self {
        Self {
            folder: layout::app_runtime(data_dir),
        }
    }

    /// Whether anything says that this site is not static. Errors count as yes.
    pub fn is_static(&self) -> bool {
        [RECORD, JOURNAL].iter().all(|name| {
            matches!(
                std::fs::symlink_metadata(self.folder.join(name)),
                Err(error) if error.kind() == io::ErrorKind::NotFound
            )
        })
    }

    fn read<T: for<'de> Deserialize<'de>>(&self, name: &str) -> Result<Option<T>> {
        let bytes = match files::read_bounded(&self.folder.join(name), MAX_BYTES) {
            Ok(bytes) => bytes,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(error) => {
                return Err(failed(&format!("runtime/app/{name} could not be read"))(
                    error,
                ));
            }
        };
        toml::from_slice(&bytes)
            .map(Some)
            .map_err(failed(&format!("runtime/app/{name} is damaged")))
    }

    fn write<T: Serialize>(&self, name: &str, value: &T) -> Result<()> {
        let text = toml::to_string(value).map_err(failed("The record could not be written"))?;
        let write = || {
            files::create_dir_all(&self.folder)?;
            restrict_to_owner(&self.folder)?;
            files::Directory::open(&self.folder)?.write(name, text.as_bytes())
        };
        write().map_err(failed("The record could not be saved"))
    }

    fn remove(&self, name: &str) -> Result<()> {
        files::remove(&self.folder.join(name)).map_err(failed("The record could not be deleted"))
    }

    pub fn load(&self) -> Result<Option<Deployment>> {
        self.read(RECORD)
    }

    /// Write a record outside of a journaled change.
    ///
    /// # Errors
    /// Refuses one that would change what the journal says. A completed change
    /// would look interrupted, and the next start would undo it, together with
    /// everything stored since.
    pub fn save(&self, deployment: &Deployment) -> Result<()> {
        self.check_journal(Some(deployment))?;
        self.write(RECORD, deployment)
    }

    /// Return to static hosting.
    ///
    /// # Errors
    /// Refuses that for the same reason as [`Self::save`].
    pub fn clear(&self) -> Result<()> {
        self.check_journal(None)?;
        self.remove(RECORD)
    }

    fn check_journal(&self, next: Option<&Deployment>) -> Result<()> {
        let Some(journal) = self.journal()? else {
            return Ok(());
        };
        if self.is_committed(&journal)? == journal.is_committed(next) {
            return Ok(());
        }
        Err(refuse(
            code::UNAVAILABLE,
            "the last change of the application is not finished; the log says why",
        ))
    }

    /// The commit point of the change in `journal`, which was saved before.
    /// Until this has replaced or deleted the record, the change can be undone.
    /// Afterwards it never is.
    pub fn commit(&self, journal: &Journal) -> Result<()> {
        let new = journal.new.as_ref();
        new.map_or_else(|| self.remove(RECORD), |new| self.write(RECORD, new))
    }

    /// Whether [`Self::commit`] has happened.
    ///
    /// # Errors
    /// Fails if the record cannot be read. The change is then neither finished
    /// nor undone.
    pub fn is_committed(&self, journal: &Journal) -> Result<bool> {
        Ok(journal.is_committed(self.load()?.as_ref()))
    }

    pub fn journal(&self) -> Result<Option<Journal>> {
        self.read(JOURNAL)
    }

    pub fn save_journal(&self, journal: &Journal) -> Result<()> {
        self.write(JOURNAL, journal)
    }

    pub fn clear_journal(&self) -> Result<()> {
        self.remove(JOURNAL)
    }
}
