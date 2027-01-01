//! The folder of each plugin, and the swap that activates a package.
//!
//! An update moves the active package to `package.previous/`, where it stays as
//! the last working version. `install.toml` is written once the new version has
//! started. Until then the package that was in `package.previous/` before waits
//! in `package.older/`, so a failed or interrupted update leaves both versions
//! as they were.
//!
//! A replacement starts on a copy of the private state. The original stays
//! in `state.before/` until the replacement has succeeded. The in-progress
//! swap identifies the actual directories even when two packages have the
//! same digest or an earlier attempt left data without an installation record.

use std::{
    collections::{BTreeMap, BTreeSet},
    fs, io,
    path::{Path, PathBuf},
};

use rusthost_package::{
    Error as PackageError, Version,
    container::{
        ContainerLimits,
        sums::{SUMS, is_sha256, sha256},
    },
    id::{OperationId, PackageId},
    manifest::HostCapability,
    plugin::PluginPackage,
    signature::PublisherKey,
};
use serde::{Deserialize, Serialize};
use tokio_util::task::task_tracker::TaskTrackerToken;

use super::sources::SourceId;
use crate::plugins::{
    calls::grant::PluginGrant,
    failure::{
        CONFLICT, PACKAGE_INVALID, Result, SETTINGS_INVALID, failed, invalid_package, refuse,
    },
    views::FoundPackage,
};
use crate::{
    host::config::package::{
        MAX_FILE_BYTES, SECRETS_FILE as SECRETS, SETTINGS_FILE as SETTINGS, Secrets, SettingsFile,
        SettingsText, parse_secrets,
    },
    platform::storage::{files, private_dir::restrict_to_owner},
};

const PACKAGE: &str = "package";
const PREVIOUS: &str = "package.previous";
const OLDER: &str = "package.older";
const RECORD: &str = "install.toml";
const STATE: &str = "state";
const STATE_BEFORE: &str = "state.before";
const STATE_COPY: &str = "state.copy";
const PENDING: &str = "install.pending";
const MAX_SUMS_BYTES: u64 = 8 * 1024 * 1024;

/// What the operator approved when installing the current version.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Approvals {
    pub operations: BTreeSet<OperationId>,
    pub host: BTreeSet<HostCapability>,
    /// Operations of other plugins that this one may call.
    pub calls: BTreeMap<PackageId, PluginGrant>,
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
    /// A custom signature key. Official releases use the pinned source instead.
    pub publisher: Option<PublisherKey>,
    /// Registered catalogue source, or `None` for a local file.
    pub source: Option<SourceId>,
    pub installed: bool,
    pub enabled: bool,
    pub monitor: bool,
    pub approved: Approvals,
}

// Never infer a rollback from the name of an operator's directory. These
// identities survive a rename and must still match before removing a copy.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Pending {
    original: files::DirectoryId,
    copy: files::DirectoryId,
    previous: Option<files::DirectoryId>,
    package: files::DirectoryId,
    before: Option<String>,
    after: String,
}

impl Pending {
    fn matches_candidate(&self, record: &Record) -> Result<bool> {
        if record.fingerprint()? == self.after {
            return Ok(true);
        }
        // A new plugin awaiting configuration can be saved disabled.
        Ok(!record.enabled
            && Record {
                enabled: true,
                ..record.clone()
            }
            .fingerprint()?
                == self.after)
    }
}

impl Record {
    fn fingerprint(&self) -> Result<String> {
        toml::to_string(self)
            .map(|text| sha256(text.as_bytes()))
            .map_err(failed("Cannot identify the installation record"))
    }
}

#[derive(Clone)]
pub struct Store {
    root: PathBuf,
    limits: ContainerLimits,
}

impl Store {
    pub const fn new(root: PathBuf, limits: ContainerLimits) -> Self {
        Self { root, limits }
    }

    fn prepare(&self) -> io::Result<()> {
        files::check_dir(&self.root)?;
        files::create_dir_all(&self.root)?;
        restrict_to_owner(&self.root)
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

    /// Return true only when this call created the plugin directory.
    pub fn prepare_folder(&self, id: &PackageId) -> Result<bool> {
        let folder = self.folder(id);
        let create = || -> io::Result<bool> {
            files::check_dir(&self.root)?;
            let created = !files::check_dir(&folder)?;
            if created {
                files::create_dir_all(&self.root)?;
                fs::create_dir(&folder)?;
                #[cfg(unix)]
                files::sync_parent(&folder)?;
            }
            restrict_to_owner(&folder)?;
            let state = folder.join(STATE);
            files::check_dir(&state)?;
            files::create_dir_all(&state)?;
            restrict_to_owner(&state)?;
            Ok(created)
        };
        create().map_err(failed("The plugin's folder could not be created"))
    }

    /// Never recursively remove a directory on first-install rollback. A
    /// process may already have left data that we cannot safely discard.
    pub fn discard_empty_install(&self, id: &PackageId) -> Result<()> {
        self.check_record(id, None)?;
        let folder = self.folder(id);
        files::check_dir(&folder).map_err(failed("Cannot inspect the plugin folder"))?;
        for path in [folder.join(STATE), folder] {
            if let Err(error) = fs::remove_dir(path)
                && !matches!(
                    error.kind(),
                    io::ErrorKind::NotFound | io::ErrorKind::DirectoryNotEmpty
                )
            {
                return Err(failed("Cannot clean up the empty plugin folder")(error));
            }
        }
        Ok(())
    }

    /// Every plugin that has a record, removed ones included.
    pub fn records(&self) -> Result<Vec<Record>> {
        self.prepare()
            .map_err(failed("The plugins folder could not be prepared"))?;
        let mut records = Vec::new();
        for id in self.folders()? {
            match self.record(&id) {
                Ok(Some(record)) => records.push(record),
                Ok(None) => {
                    if let Err(error) = self.recover_pending(&id, None) {
                        log::error!("Plugin {id}: {}", error.message);
                    }
                }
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
    pub fn found(&self) -> Result<(Vec<PathBuf>, Vec<FoundPackage>)> {
        let mut found = Vec::new();
        let mut damaged = Vec::new();
        for id in self.folders()? {
            match self.record(&id) {
                Err(error) => damaged.push(FoundPackage {
                    path: self.folder(&id).join(RECORD),
                    package: Err(format!("{id}: {}", error.message)),
                }),
                Ok(record)
                    if !record.as_ref().is_some_and(|record| record.installed)
                        && self.package_dir(&id).is_dir() =>
                {
                    found.push(self.package_dir(&id));
                }
                Ok(_) => {}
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
        Ok((found, damaged))
    }

    fn read(&self, id: &PackageId, name: &str) -> Result<Option<String>> {
        files::check_dir(&self.root)
            .and_then(|_| files::check_dir(&self.folder(id)))
            .map_err(failed("A plugin directory is unsafe"))?;
        match files::read_bounded(&self.folder(id).join(name), MAX_FILE_BYTES) {
            Ok(bytes) => String::from_utf8(bytes)
                .map(Some)
                .map_err(failed("A plugin file is not valid text")),
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(error) => Err(failed("A plugin file could not be read")(error)),
        }
    }

    fn write<G>(
        &self,
        id: &PackageId,
        name: &str,
        text: &str,
        check: impl FnOnce() -> Result<G>,
    ) -> Result<()> {
        files::check_dir(&self.root).map_err(failed("The plugins folder is unsafe"))?;
        files::Directory::open(&self.folder(id))
            .and_then(|folder| folder.write_guarded(name, text.as_bytes(), check))
            .map_err(failed("A plugin file could not be saved"))?
    }

    pub fn record(&self, id: &PackageId) -> Result<Option<Record>> {
        self.read(id, RECORD)?
            .map(|text| {
                let record: Record = toml::from_str(&text)
                    .map_err(|_invalid| refuse(CONFLICT, "install.toml is damaged"))?;
                if record.id != *id {
                    return Err(refuse(CONFLICT, "install.toml belongs to another plugin"));
                }
                if !is_sha256(&record.digest)
                    || record.source.as_ref().is_some_and(|source| {
                        if source.name == super::sources::OFFICIAL {
                            !source.is_official() || record.publisher.is_some()
                        } else {
                            record.publisher.is_none()
                        }
                    })
                    || (!record.installed && record.enabled)
                {
                    return Err(refuse(CONFLICT, "install.toml is inconsistent"));
                }
                Ok(record)
            })
            .transpose()
    }

    /// An unreadable record never means the ID is free to take over.
    pub fn check_record(&self, id: &PackageId, expected: Option<&Record>) -> Result<()> {
        if self.record(id)?.as_ref() != expected {
            return Err(refuse(
                CONFLICT,
                format!("install.toml of {id} changed; restart RustHost"),
            ));
        }
        Ok(())
    }

    pub fn save_record(&self, record: &Record) -> Result<()> {
        self.save_record_if(record, || Ok(()))
    }

    pub(super) fn save_record_if<G>(
        &self,
        record: &Record,
        check: impl FnOnce() -> Result<G>,
    ) -> Result<()> {
        let text = toml::to_string(record).map_err(failed("install.toml could not be written"))?;
        if u64::try_from(text.len()).unwrap_or(u64::MAX) > MAX_FILE_BYTES {
            return Err(refuse(CONFLICT, "install.toml would be too large"));
        }
        self.write(&record.id, RECORD, &text, check)
    }

    /// Undo a completed rename if the candidate fails the live handoff.
    /// Never overwrite an intervening record or discard private state.
    pub(super) fn undo_activation(
        &self,
        candidate: &Record,
        previous: Option<&Record>,
    ) -> Result<()> {
        let current = || self.check_record(&candidate.id, Some(candidate));
        if let Some(previous) = previous {
            return self.save_record_if(previous, current);
        }
        files::check_dir(&self.root).map_err(failed("The plugins folder is unsafe"))?;
        let folder = self.folder(&candidate.id);
        let _lock =
            files::Directory::open(&folder).map_err(failed("Cannot lock the plugin folder"))?;
        current()?;
        files::remove(&folder.join(RECORD))
            .map_err(failed("Cannot undo the new installation record"))
    }

    /// # Errors
    /// Fails if the file is damaged; the message says how.
    pub fn settings(&self, id: &PackageId) -> Result<Option<SettingsFile>> {
        self.read(id, SETTINGS)?
            .map(|text| {
                SettingsFile::parse(&text).map_err(|problem| {
                    refuse(
                        SETTINGS_INVALID,
                        format!("settings.toml of {id}: {problem}"),
                    )
                })
            })
            .transpose()
    }

    pub fn save_settings(&self, id: &PackageId, file: &SettingsText) -> Result<()> {
        self.write(id, file.name, &file.text, || Ok(()))
    }

    pub fn secrets(&self, id: &PackageId) -> Result<Secrets> {
        self.read(id, SECRETS)?.map_or_else(
            || Ok(Secrets::new()),
            |text| {
                parse_secrets(&text).map_err(|problem| {
                    refuse(SETTINGS_INVALID, format!("secrets.toml of {id} {problem}"))
                })
            },
        )
    }

    /// Whether settings, secrets or state of an earlier installation exist.
    pub fn has_kept_data(&self, id: &PackageId) -> bool {
        !self.kept_data(id).is_empty()
    }

    pub(super) fn kept_data(&self, id: &PackageId) -> Vec<&'static str> {
        let folder = self.folder(id);
        // Treat inaccessible data as present for reuse and downgrade consent.
        let present = |name| folder.join(name).try_exists().unwrap_or(true);
        let state = match fs::read_dir(folder.join(STATE)) {
            Ok(mut entries) => entries.next().is_some(),
            Err(error) => error.kind() != io::ErrorKind::NotFound,
        };
        [
            (SETTINGS, present(SETTINGS)),
            (SECRETS, present(SECRETS)),
            (STATE, state),
        ]
        .into_iter()
        .filter_map(|(name, exists)| exists.then_some(name))
        .collect()
    }

    /// Open the active package and check every file in it.
    pub fn open_package(&self, id: &PackageId) -> Result<PluginPackage> {
        PluginPackage::open(&self.package_dir(id), &self.limits).map_err(invalid_package)
    }

    /// Put `staged` in place and keep the active package as the previous one.
    /// If this fails, everything is as before. Otherwise [`Self::finish_swap`]
    /// or [`Self::swap_back`] has to follow.
    pub fn swap_in(
        &self,
        record: &Record,
        previous_record: Option<&Record>,
        staged: &Path,
        protect: bool,
    ) -> Result<()> {
        let id = &record.id;
        let folder = self.folder(id);
        let (package, previous) = (folder.join(PACKAGE), folder.join(PREVIOUS));
        let replaces =
            files::check_dir(&package).map_err(failed("Cannot inspect the current package"))?;
        if protect {
            self.stage_copy(record, previous_record, staged)?;
        }
        let swap = || -> io::Result<()> {
            if replaces {
                if previous.exists() {
                    let older = folder.join(OLDER);
                    remove_dir(&older)?;
                    fs::rename(&previous, &older)?;
                }
                fs::rename(&package, &previous)?;
            }
            fs::rename(staged, &package)?;
            if protect {
                fs::rename(folder.join(STATE), folder.join(STATE_BEFORE))?;
                fs::rename(folder.join(STATE_COPY), folder.join(STATE))?;
            }
            Ok(())
        };
        swap().map_err(|error| {
            let hint = if error.kind() == io::ErrorKind::CrossesDevices {
                " (plugins/ and runtime/ must be on the same filesystem)"
            } else {
                ""
            };
            // Whatever was moved goes back, so the old version stays usable.
            let undone = if protect || (replaces && !package.exists()) {
                self.swap_back(id, replaces)
            } else {
                self.bring_back_older(id)
                    .map_err(failed("The previous version could not be kept"))
            };
            if let Err(error) = undone {
                log::error!("Plugin {id}: {}", error.message);
            }
            failed("The new version could not be moved into place")(format!("{error}{hint}"))
        })
    }

    /// The new package works and is recorded. Keep the one it replaced as the
    /// only previous version if `worked` recognises its digest. A package that
    /// is damaged or was never installed does not push out the last good one.
    ///
    /// Blocking: it checks every file of the previous package.
    pub fn finish_swap(&self, id: &PackageId, worked: impl FnOnce(&str) -> bool) {
        let folder = self.folder(id);
        let previous = folder.join(PREVIOUS);
        let keep = previous.exists()
            && match PluginPackage::open(&previous, &self.limits) {
                Ok(package) => worked(&package.digest()),
                Err(PackageError::Invalid(_)) => false,
                Err(PackageError::Io(error)) => {
                    // It may be fine, so nothing is deleted. The next start
                    // tries again.
                    log::warn!("Plugin {id}: the previous version could not be read: {error}");
                    return;
                }
            };
        let settled = if keep {
            remove_dir(&folder.join(OLDER))
        } else {
            remove_dir(&previous).and_then(|()| self.bring_back_older(id))
        };
        if let Err(error) = settled {
            log::warn!("Plugin {id}: an old version could not be deleted: {error}");
        }
    }

    /// Save evidence before the first rename. Without it, a re-signed
    /// package cannot be distinguished from the one that it replaced.
    fn stage_copy(&self, record: &Record, old: Option<&Record>, staged: &Path) -> Result<()> {
        let id = &record.id;
        let folder = self.folder(id);
        let state = folder.join(STATE);
        let copy = folder.join(STATE_COPY);
        let package = folder.join(PACKAGE);
        if files::check_dir(&folder.join(STATE_BEFORE))
            .map_err(failed("Cannot check the previous state"))?
        {
            return Err(refuse(
                CONFLICT,
                "The previous plugin state is still pending",
            ));
        }
        let prepare = || -> io::Result<_> {
            remove_dir(&copy)?;
            files::copy_dir(&state, &copy)?;
            restrict_to_owner(&copy)?;
            Ok((
                files::DirectoryId::read(&state)?,
                files::DirectoryId::read(&copy)?,
                files::check_dir(&package)?
                    .then(|| files::DirectoryId::read(&package))
                    .transpose()?,
                files::DirectoryId::read(staged)?,
            ))
        };
        let (original, copy_id, previous, package) = prepare().map_err(|error| {
            if let Err(problem) = remove_dir(&copy) {
                log::warn!("Plugin {id}: a copy of its state could not be deleted: {problem}");
            }
            failed("The state could not be copied, so the replacement was not tried")(error)
        })?;
        let pending = Pending {
            original,
            copy: copy_id,
            previous,
            package,
            before: old.map(Record::fingerprint).transpose()?,
            after: record.fingerprint()?,
        };
        let text = toml::to_string(&pending).map_err(failed("Cannot describe the plugin swap"))?;
        self.write(id, PENDING, &text, || {
            self.check_record(id, old)?;
            if self.pending(id)?.is_some() {
                return Err(refuse(CONFLICT, "An earlier plugin swap is still pending"));
            }
            Ok(())
        })
    }

    fn pending(&self, id: &PackageId) -> Result<Option<Pending>> {
        self.read(id, PENDING)?
            .map(|text| {
                toml::from_str(&text)
                    .map_err(|_error| refuse(CONFLICT, "install.pending is damaged"))
            })
            .transpose()
    }

    /// Removing the marker commits even an identical repair. Flush the
    /// directory before cleanup, outside the live publication guard.
    pub(in crate::plugins) fn commit_swap(&self, record: &Record) -> Result<()> {
        let pending = self
            .pending(&record.id)?
            .ok_or_else(|| refuse(CONFLICT, "The pending plugin swap is missing"))?;
        if !record.installed || !pending.matches_candidate(record)? {
            return Err(refuse(
                CONFLICT,
                "The plugin record changed during the swap. Both versions were kept",
            ));
        }
        let folder = self.folder(&record.id);
        pending
            .package
            .verify(&folder.join(PACKAGE))
            .and_then(|()| pending.copy.verify(&folder.join(STATE)))
            .and_then(|()| pending.original.verify(&folder.join(STATE_BEFORE)))
            .and_then(|()| fs::remove_file(folder.join(PENDING)))
            .map_err(failed("Cannot commit the plugin swap"))
    }

    /// The installation record is the commit point for a changed record.
    /// An identical record needs the extra decision made by `commit_swap`.
    pub(in crate::plugins) fn recover_pending(
        &self,
        id: &PackageId,
        record: Option<&Record>,
    ) -> Result<bool> {
        let Some(pending) = self.pending(id)? else {
            return Ok(false);
        };
        let current = record.map(Record::fingerprint).transpose()?;
        if current == pending.before {
            self.undo_pending(id, &pending)?;
            return Ok(true);
        }
        let record = record
            .ok_or_else(|| refuse(CONFLICT, "The plugin record disappeared during the swap"))?;
        self.commit_swap(record)?;
        Ok(false)
    }

    /// Validate both directory pairs before changing either. A crash can
    /// leave either pair between renames, including during rollback itself.
    fn undo_pending(&self, id: &PackageId, pending: &Pending) -> Result<()> {
        let folder = self.folder(id);
        let package = folder.join(PACKAGE);
        let previous = folder.join(PREVIOUS);
        let state = folder.join(STATE);
        let before = folder.join(STATE_BEFORE);
        let copy = folder.join(STATE_COPY);
        let restore = || -> io::Result<()> {
            let moved = files::check_dir(&before)?;
            if moved {
                pending.original.verify(&before)?;
                if files::check_dir(&state)? {
                    pending.copy.verify(&state)?;
                }
            } else {
                pending.original.verify(&state)?;
            }
            if files::check_dir(&copy)? {
                pending.copy.verify(&copy)?;
            }
            let current = files::check_dir(&package)?
                .then(|| files::DirectoryId::read(&package))
                .transpose()?;
            let replaced = current != pending.previous;
            if replaced {
                if current.is_some() {
                    pending.package.verify(&package)?;
                }
                if let Some(original) = &pending.previous {
                    original.verify(&previous)?;
                }
            }
            if moved {
                remove_dir(&state)?;
                fs::rename(&before, &state)?;
            }
            remove_dir(&copy)?;
            if replaced {
                remove_dir(&package)?;
                if pending.previous.is_some() {
                    fs::rename(&previous, &package)?;
                }
            }
            self.bring_back_older(id)?;
            files::remove(&folder.join(PENDING))
        };
        restore().map_err(failed("Cannot restore the interrupted plugin swap"))
    }

    /// The replacement works and is recorded: its copy is the state now.
    fn drop_state_before(&self, id: &PackageId) -> Result<()> {
        let folder = self.folder(id);
        let (before, copy) = (folder.join(STATE_BEFORE), folder.join(STATE_COPY));
        // Under its own name it could be restored later.
        let drop = || {
            if before.exists() {
                if !files::check_dir(&folder.join(STATE))? {
                    return Err(io::Error::other("the active plugin state is missing"));
                }
                #[cfg(unix)]
                files::sync_parent(&before)?;
                remove_dir(&copy)?;
                fs::rename(&before, &copy)?;
            }
            remove_dir(&copy)
        };
        drop().map_err(failed(
            "The state from before replacement could not be deleted",
        ))
    }

    /// End what an earlier replacement left if it could not do so itself. Otherwise
    /// its old state would later replace the one that is in use.
    pub fn settle_state(&self, record: &Record) -> Result<()> {
        self.recover_pending(&record.id, Some(record))?;
        if record.installed && self.is_recorded(record, PACKAGE) {
            self.drop_state_before(&record.id)
        } else if record.installed && self.is_recorded(record, PREVIOUS) {
            self.restore_state(&record.id)
        } else if self
            .folder(&record.id)
            .join(STATE_BEFORE)
            .try_exists()
            .map_err(failed("Cannot check the saved plugin state"))?
        {
            Err(refuse(
                PACKAGE_INVALID,
                "the active plugin state is uncertain. Check the installation record and retained packages",
            ))
        } else {
            Ok(())
        }
    }

    /// Whether a folder holds the package that the record names.
    fn is_recorded(&self, record: &Record, name: &str) -> bool {
        let sums = self.folder(&record.id).join(name).join(SUMS);
        files::read_bounded(&sums, MAX_SUMS_BYTES).is_ok_and(|sums| sha256(&sums) == record.digest)
    }

    /// Put back the state as it was before a replacement that did not succeed.
    fn restore_state(&self, id: &PackageId) -> Result<()> {
        let folder = self.folder(id);
        let state = folder.join(STATE);
        let before = folder.join(STATE_BEFORE);
        let restore = || {
            if files::check_dir(&before)? {
                remove_dir(&state)?;
                fs::rename(&before, &state)?;
            }
            remove_dir(&folder.join(STATE_COPY))
        };
        restore().map_err(failed("The plugin's state could not be restored"))
    }

    /// Undo a complete [`Self::swap_in`]. `replaced` says whether there was an
    /// active package, which is the previous one now.
    pub fn swap_back(&self, id: &PackageId, replaced: bool) -> Result<()> {
        let folder = self.folder(id);
        if let Some(pending) = self.pending(id)? {
            return self.undo_pending(id, &pending);
        }
        // First: once the old package is back, nothing shows that this is needed.
        self.restore_state(id)?;
        let restore = || {
            let package = folder.join(PACKAGE);
            remove_dir(&package)?;
            if replaced {
                fs::rename(folder.join(PREVIOUS), &package)?;
            }
            self.bring_back_older(id)
        };
        restore().map_err(failed("The previous version could not be restored"))
    }

    fn bring_back_older(&self, id: &PackageId) -> io::Result<()> {
        let folder = self.folder(id);
        let (previous, older) = (folder.join(PREVIOUS), folder.join(OLDER));
        if older.exists() && !previous.exists() {
            fs::rename(older, previous)?;
        }
        Ok(())
    }

    /// Delete the package and its previous version, and keep settings, secrets
    /// and state.
    pub fn remove_package(&self, id: &PackageId) -> Result<()> {
        [PACKAGE, PREVIOUS, OLDER]
            .iter()
            .try_for_each(|name| remove_dir(&self.folder(id).join(name)))
            .map_err(failed("The package could not be deleted"))
    }

    /// Delete everything about a removed plugin.
    pub fn delete_data(&self, id: &PackageId) -> Result<()> {
        remove_dir(&self.folder(id)).map_err(failed("The plugin's data could not be deleted"))
    }

    /// Undo an update that was interrupted before its record was written, or
    /// complete it if only the cleanup is missing.
    ///
    /// # Errors
    /// Fails if neither package matches the record. A previous version is not
    /// a replacement for damaged files.
    pub fn recover(&self, record: &Record) -> Result<bool> {
        let folder = self.folder(&record.id);
        if self.recover_pending(&record.id, Some(record))? {
            return Ok(true);
        }
        if self.is_recorded(record, PACKAGE) {
            // Tried again before the next change.
            if let Err(error) = self.settle_state(record) {
                log::warn!("Plugin {}: {}", record.id, error.message);
            } else if folder.join(OLDER).exists() {
                self.finish_swap(&record.id, |digest| digest != record.digest);
            }
            return Ok(false);
        }
        if self.is_recorded(record, PREVIOUS) {
            log::warn!(
                "Plugin {}: an update did not finish; version {} is active again",
                record.id,
                record.version
            );
            self.swap_back(&record.id, true)?;
            return Ok(true);
        }
        // Neither package establishes which state was committed. Keep both.
        Err(refuse(
            PACKAGE_INVALID,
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

/// Drop may run on a runtime worker, including when a request is cancelled.
/// These private temporary paths are unique and never used for the next job.
pub(in crate::plugins) fn retire_folder(path: PathBuf, pending: Option<TaskTrackerToken>) {
    let cleanup = move || {
        if let Err(error) = remove_dir(&path) {
            log::warn!("A temporary folder could not be deleted: {error}");
        }
        drop(pending);
    };
    if let Ok(runtime) = tokio::runtime::Handle::try_current() {
        runtime.spawn_blocking(cleanup);
    } else {
        cleanup();
    }
}
