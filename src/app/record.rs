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
    plugins::failure::{Result, failed},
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

/// An application that the operator approved.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Approved {
    pub id: PackageId,
    pub version: Version,
    /// The number of its last applied migration.
    pub schema: u32,
    /// Granted capabilities. A declared one that is missing here was declined.
    pub capabilities: BTreeSet<AppCapability>,
    #[serde(default)]
    pub plugins: BTreeMap<PackageId, PluginGrant>,
    pub declaration: Declaration,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Deployment {
    pub state: State,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub app: Option<Approved>,
}

/// Written before the database changes, so that an interrupted activation can
/// be undone.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Journal {
    pub had_database: bool,
    /// What the record says once the activation is complete.
    pub new: Deployment,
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

    /// Replacing this file is the commit point of an activation.
    pub fn save(&self, deployment: &Deployment) -> Result<()> {
        self.write(RECORD, deployment)
    }

    /// Return to static hosting.
    pub fn clear(&self) -> Result<()> {
        self.remove(RECORD)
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
