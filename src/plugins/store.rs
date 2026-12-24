//! The folder of each plugin, and the swap that activates a package.
//!
//! `install.toml` is written last. Until then the old package is in
//! `package.previous/`, so an interrupted update is undone at the next start.

use std::{
    collections::BTreeSet,
    fs, io,
    path::{Path, PathBuf},
};

use rusthost_package::{
    Version,
    container::{
        ContainerLimits,
        sums::{SUMS, sha256},
    },
    id::{OperationId, PackageId},
    manifest::HostCapability,
    plugin::PluginPackage,
    signature::PublisherKey,
};
use serde::{Deserialize, Serialize};

use super::{
    failure::{CONFLICT, Result, failed, invalid_package, refuse},
    settings::{Secrets, SettingsFile, parse_secrets, render_secrets},
};
use crate::storage::{files, private_dir::restrict_to_owner};

const PACKAGE: &str = "package";
const PREVIOUS: &str = "package.previous";
const RECORD: &str = "install.toml";
const SETTINGS: &str = "settings.toml";
const SECRETS: &str = "secrets.toml";
const STATE: &str = "state";
/// Far above any real file of ours.
const MAX_FILE_BYTES: u64 = 1024 * 1024;
const MAX_SUMS_BYTES: u64 = 8 * 1024 * 1024;

/// What the operator approved when installing the current version.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Approvals {
    pub operations: BTreeSet<OperationId>,
    pub host: BTreeSet<HostCapability>,
    /// Operations of other plugins that this one may call.
    pub calls: BTreeSet<OperationId>,
}

/// `install.toml`. It stays after a removal, to recognise the publisher of the
/// settings and state that were kept.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Record {
    pub id: PackageId,
    pub version: Version,
    /// Digest of the active package.
    pub digest: String,
    /// `None` for an unsigned package.
    pub publisher: Option<PublisherKey>,
    /// Name of the catalogue source, or `None` for a local file.
    pub source: Option<String>,
    pub installed: bool,
    pub enabled: bool,
    pub monitor: bool,
    pub approved: Approvals,
}

#[derive(Clone)]
pub struct Store {
    root: PathBuf,
    limits: ContainerLimits,
}

impl Store {
    pub fn open(root: PathBuf, limits: ContainerLimits) -> io::Result<Self> {
        files::create_dir_all(&root)?;
        restrict_to_owner(&root)?;
        Ok(Self { root, limits })
    }

    pub const fn limits(&self) -> &ContainerLimits {
        &self.limits
    }

    fn folder(&self, id: &PackageId) -> PathBuf {
        self.root.join(id.as_str())
    }

    pub fn package_dir(&self, id: &PackageId) -> PathBuf {
        self.folder(id).join(PACKAGE)
    }

    pub fn state_dir(&self, id: &PackageId) -> PathBuf {
        self.folder(id).join(STATE)
    }

    /// Create what every plugin folder has, without touching what exists.
    pub fn prepare_folder(&self, id: &PackageId) -> Result<()> {
        let folder = self.folder(id);
        let create = || {
            files::create_dir_all(&folder)?;
            restrict_to_owner(&folder)?;
            let state = folder.join(STATE);
            files::create_dir_all(&state)?;
            restrict_to_owner(&state)
        };
        create().map_err(failed("The plugin's folder could not be created"))
    }

    /// Every plugin that has a record, removed ones included.
    pub fn records(&self) -> Result<Vec<Record>> {
        let mut records = Vec::new();
        for id in self.folders()? {
            match self.record(&id) {
                Ok(Some(record)) => records.push(record),
                Ok(None) => {}
                Err(error) => log::error!("Plugin {id}: {}", error.message),
            }
        }
        Ok(records)
    }

    fn folders(&self) -> Result<Vec<PackageId>> {
        let list = || -> io::Result<Vec<PackageId>> {
            let mut ids = Vec::new();
            for entry in fs::read_dir(&self.root)? {
                let entry = entry?;
                if entry.file_type()?.is_dir()
                    && let Some(id) = entry
                        .file_name()
                        .to_str()
                        .and_then(|name| name.parse().ok())
                {
                    ids.push(id);
                }
            }
            ids.sort();
            Ok(ids)
        };
        list().map_err(failed("The plugins folder could not be read"))
    }

    /// Packages that somebody put into the plugins folder: `.rhp` files, and
    /// unpacked packages without a record.
    pub fn found(&self) -> Result<Vec<PathBuf>> {
        let mut found = Vec::new();
        for id in self.folders()? {
            let installed = self.record(&id)?.is_some_and(|record| record.installed);
            if !installed && self.package_dir(&id).is_dir() {
                found.push(self.package_dir(&id));
            }
        }
        let list = || -> io::Result<Vec<PathBuf>> {
            fs::read_dir(&self.root)?
                .map(|entry| entry.map(|entry| entry.path()))
                .collect()
        };
        let mut packages = list().map_err(failed("The plugins folder could not be read"))?;
        packages.retain(|path| {
            path.is_file()
                && path
                    .extension()
                    .is_some_and(|extension| extension == rusthost_package::plugin::EXTENSION)
        });
        packages.sort();
        found.append(&mut packages);
        Ok(found)
    }

    fn read(&self, id: &PackageId, name: &str) -> Result<Option<String>> {
        match files::read_bounded(&self.folder(id).join(name), MAX_FILE_BYTES) {
            Ok(bytes) => String::from_utf8(bytes)
                .map(Some)
                .map_err(failed("A plugin file is not valid text")),
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(error) => Err(failed("A plugin file could not be read")(error)),
        }
    }

    fn write(&self, id: &PackageId, name: &str, text: &str) -> Result<()> {
        files::Directory::open(&self.folder(id))
            .and_then(|folder| folder.write(name, text.as_bytes()))
            .map_err(failed("A plugin file could not be saved"))
    }

    pub fn record(&self, id: &PackageId) -> Result<Option<Record>> {
        self.read(id, RECORD)?
            .map(|text| {
                let record: Record =
                    toml::from_str(&text).map_err(failed("install.toml is damaged"))?;
                if record.id == *id {
                    Ok(record)
                } else {
                    Err(refuse(CONFLICT, "install.toml belongs to another plugin"))
                }
            })
            .transpose()
    }

    pub fn save_record(&self, record: &Record) -> Result<()> {
        let text = toml::to_string(record).map_err(failed("install.toml could not be written"))?;
        self.write(&record.id, RECORD, &text)
    }

    /// # Errors
    /// Fails if the file is damaged; the message says how.
    pub fn settings(&self, id: &PackageId) -> Result<Option<SettingsFile>> {
        self.read(id, SETTINGS)?
            .map(|text| {
                SettingsFile::parse(&text).map_err(|problem| {
                    refuse(
                        super::failure::SETTINGS_INVALID,
                        format!("settings.toml of {id}: {problem}"),
                    )
                })
            })
            .transpose()
    }

    pub fn save_settings(&self, package: &PluginPackage, settings: &SettingsFile) -> Result<()> {
        self.write(&package.manifest.id, SETTINGS, &settings.render(package))
    }

    pub fn secrets(&self, id: &PackageId) -> Result<Secrets> {
        self.read(id, SECRETS)?.map_or_else(
            || Ok(Secrets::new()),
            |text| {
                parse_secrets(&text).map_err(|problem| {
                    refuse(
                        super::failure::SETTINGS_INVALID,
                        format!("secrets.toml of {id} {problem}"),
                    )
                })
            },
        )
    }

    pub fn save_secrets(&self, id: &PackageId, secrets: &Secrets) -> Result<()> {
        self.write(id, SECRETS, &render_secrets(secrets))
    }

    /// Whether settings, secrets or state of an earlier installation exist.
    pub fn has_kept_data(&self, id: &PackageId) -> bool {
        let folder = self.folder(id);
        folder.join(SETTINGS).exists()
            || folder.join(SECRETS).exists()
            || fs::read_dir(folder.join(STATE)).is_ok_and(|mut entries| entries.next().is_some())
    }

    /// Open the active package and check every file in it.
    pub fn open_package(&self, id: &PackageId) -> Result<PluginPackage> {
        PluginPackage::open(&self.package_dir(id), &self.limits).map_err(invalid_package)
    }

    /// Put `staged` in place and keep the active package as the previous one.
    pub fn swap_in(&self, id: &PackageId, staged: &Path) -> Result<()> {
        let (package, previous) = (self.package_dir(id), self.folder(id).join(PREVIOUS));
        let swap = || {
            if package.exists() {
                remove_dir(&previous)?;
                fs::rename(&package, &previous)?;
            }
            fs::rename(staged, &package)
        };
        swap().map_err(|error| {
            let hint = if error.kind() == io::ErrorKind::CrossesDevices {
                " (plugins/ and runtime/ must be on the same filesystem)"
            } else {
                ""
            };
            // Whatever was moved goes back, so the old version stays usable.
            if !package.exists()
                && let Err(error) = self.swap_back(id)
            {
                log::error!("Plugin {id}: {}", error.message);
            }
            failed("The new version could not be moved into place")(format!("{error}{hint}"))
        })
    }

    /// The new package works, so the previous one is no longer needed.
    pub fn finish_swap(&self, id: &PackageId) {
        if let Err(error) = remove_dir(&self.folder(id).join(PREVIOUS)) {
            log::warn!("Plugin {id}: the previous version could not be deleted: {error}");
        }
    }

    /// Undo [`Self::swap_in`].
    pub fn swap_back(&self, id: &PackageId) -> Result<()> {
        let (package, previous) = (self.package_dir(id), self.folder(id).join(PREVIOUS));
        let restore = || {
            if previous.exists() {
                remove_dir(&package)?;
                fs::rename(&previous, &package)?;
            }
            Ok::<_, io::Error>(())
        };
        restore().map_err(failed("The previous version could not be restored"))
    }

    /// Delete the package and keep settings, secrets and state.
    pub fn remove_package(&self, id: &PackageId) -> Result<()> {
        remove_dir(&self.package_dir(id))
            .and_then(|()| remove_dir(&self.folder(id).join(PREVIOUS)))
            .map_err(failed("The package could not be deleted"))
    }

    /// Delete everything about a removed plugin.
    pub fn delete_data(&self, id: &PackageId) -> Result<()> {
        remove_dir(&self.folder(id)).map_err(failed("The plugin's data could not be deleted"))
    }

    /// Undo an update that was interrupted before its record was written.
    ///
    /// # Errors
    /// Fails if neither package matches the record.
    pub fn recover(&self, record: &Record) -> Result<()> {
        let folder = self.folder(&record.id);
        let matches = |name: &str| {
            files::read_bounded(&folder.join(name).join(SUMS), MAX_SUMS_BYTES)
                .is_ok_and(|sums| sha256(&sums) == record.digest)
        };
        if matches(PACKAGE) {
            self.finish_swap(&record.id);
            return Ok(());
        }
        if matches(PREVIOUS) {
            log::warn!(
                "Plugin {}: an update did not finish; version {} is active again",
                record.id,
                record.version
            );
            return self.swap_back(&record.id);
        }
        Err(refuse(
            super::failure::PACKAGE_INVALID,
            "the installed files were changed or are missing; install the plugin again",
        ))
    }
}

/// Like [`fs::remove_dir_all`], but a missing folder is fine.
pub fn remove_dir(path: &Path) -> io::Result<()> {
    match fs::remove_dir_all(path) {
        Err(error) if error.kind() != io::ErrorKind::NotFound => Err(error),
        _ => Ok(()),
    }
}
