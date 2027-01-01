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
    container::sums::{is_sha256, sha256},
    id::{OperationId, PackageId},
    manifest::app::{AppCapability, AppManifest},
    signature::PublisherKey,
};
use serde::{Deserialize, Serialize};

use crate::{
    platform::storage::{files, layout, private_dir::restrict_to_owner},
    plugins::failure::{Result, code, failed, refuse},
};

const RECORD: &str = "deployment.toml";
const JOURNAL: &str = "journal.toml";
const RESTORE: &str = "restore.toml";
const DELETION: &str = "deletion.toml";
pub(super) const RECEIPT: &str = "journal.sha256";
const MAX_BYTES: u64 = 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum State {
    /// Backup has durably recorded the exchange and closed the site.
    Restoring,
    /// The operator asked for an application, and approved nothing yet.
    Requested,
    Active,
    /// Approved, but the last attempt to run it failed.
    Unavailable,
}

pub use crate::plugins::calls::grant::PluginGrant;

/// What the manifest asked for when the operator approved it. A manifest that
/// asks for more needs a new approval.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Declaration {
    pub has_handler: bool,
    /// Whether each request is required, including those not granted.
    pub capabilities: BTreeMap<AppCapability, bool>,
    #[serde(default)]
    pub plugins: BTreeMap<PackageId, DeclaredPlugin>,
    /// Routes without protection against requests from other sites.
    #[serde(default)]
    pub cross_origin: BTreeSet<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeclaredPlugin {
    pub required: bool,
    pub version: VersionReq,
    pub operations: BTreeSet<OperationId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub publisher: Option<PublisherKey>,
}

impl Declaration {
    pub fn of(manifest: &AppManifest) -> Self {
        Self {
            has_handler: manifest.module.is_some(),
            capabilities: manifest
                .capabilities
                .iter()
                .map(|request| (request.capability, request.required))
                .collect(),
            plugins: manifest
                .plugins
                .iter()
                .map(|need| {
                    let declared = DeclaredPlugin {
                        required: need.required,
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
                (!wanted.required || seen.required)
                    && seen.version == wanted.version
                    && seen.publisher == wanted.publisher
                    && wanted.operations.is_subset(&seen.operations)
            })
        };
        (!wanted.has_handler || self.has_handler)
            && wanted.capabilities.iter().all(|(cap, required)| {
                self.capabilities
                    .get(cap)
                    .is_some_and(|seen| !required || *seen)
            })
            && wanted.cross_origin.is_subset(&self.cross_origin)
            && wanted.plugins.iter().all(plugin_seen)
    }
}

/// The package that installed an application.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FromPackage {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub update_source: Option<String>,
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
    /// A damaged receipt must not grant undeclared authority on restart.
    pub(super) fn valid_grants(&self) -> bool {
        self.capabilities
            .iter()
            .all(|cap| self.declaration.capabilities.contains_key(cap))
            && self.plugins.iter().all(|(id, grant)| {
                self.declaration.plugins.get(id).is_some_and(|need| {
                    grant.version == need.version
                        && grant.operations == need.operations
                        && need
                            .publisher
                            .as_ref()
                            .is_none_or(|key| grant.publisher() == Some(key))
                })
            })
    }

    /// Record the version accepted for activation. Retire
    /// dropped permissions so even restoring the old file needs approval.
    pub(super) fn restrict_to(&mut self, manifest: &AppManifest) -> Result<()> {
        let wanted = Declaration::of(manifest);
        if !self.valid_grants() || !self.declaration.covers(&wanted) {
            return Err(refuse(
                code::NOT_APPROVED,
                "the application asks for more than was approved; approve the application again",
            ));
        }
        self.capabilities
            .retain(|cap| wanted.capabilities.contains_key(cap));
        self.plugins.retain(|id, grant| {
            if let Some(need) = wanted.plugins.get(id) {
                grant.operations.retain(|op| need.operations.contains(op));
                true
            } else {
                false
            }
        });
        self.declaration = wanted;
        self.version.clone_from(&manifest.version);
        Ok(())
    }

    /// Internal tables for sessions and jobs need no guest SQL grant.
    pub(super) fn check_migrations(&self, pending: usize) -> Result<()> {
        if pending > 0 && !self.capabilities.contains(&AppCapability::Database) {
            return Err(refuse(
                code::NOT_APPROVED,
                "the pending migrations need database permission",
            ));
        }
        Ok(())
    }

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

impl Deployment {
    fn valid(&self) -> bool {
        match (self.state, &self.app) {
            (State::Requested, None) => true,
            (State::Active | State::Unavailable, Some(app)) => {
                app.valid_grants() && app.package.as_ref().is_none_or(|p| is_sha256(&p.digest))
            }
            _ => false,
        }
    }
}

/// Written before anything changes, so that an interrupted activation or removal
/// can be undone.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Journal {
    /// The deployment at the start of the transition. A different record is
    /// never evidence that the old code or database should be restored.
    pub before: Option<Deployment>,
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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub database: Option<DatabaseStep>,
}

/// Bind the migration to the closed database from before this change. If a
/// restore lost the backup, never infer from its absence that no SQL ran.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum DatabaseStep {
    Create,
    Migrate(String),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SiteStep {
    pub original: files::DirectoryId,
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

impl SiteStep {
    pub fn prefix(before: Option<&Approved>) -> String {
        before.map_or_else(
            || "site".to_owned(),
            |app| format!("{}-{}", app.id, app.version),
        )
    }

    pub fn valid(&self, before: Option<&Approved>) -> bool {
        let Some((prefix, suffix)) = self.aside.rsplit_once('-') else {
            return false;
        };
        if self.old != OldCode::of(before) || prefix != Self::prefix(before) || !is_hex(suffix, 8) {
            return false;
        }
        self.dropped.as_ref().is_none_or(|drop| {
            before.is_none()
                && super::lifecycle::site_folder::drop_name(&drop.name)
                && drop.kept_as == format!("{}-{}", self.aside, drop.name)
        })
    }
}

pub(super) fn is_hex(text: &str, len: usize) -> bool {
    text.len() == len && text.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn invalid_journal() -> crate::plugins::failure::CallError {
    refuse(
        code::UNAVAILABLE,
        "the application journal does not match the change or its rollback folder",
    )
}

impl Journal {
    fn valid(&self) -> bool {
        let before = self.before.as_ref().and_then(|record| record.app.as_ref());
        if self
            .before
            .as_ref()
            .is_some_and(|record| !record.valid() || before.is_none())
        {
            return false;
        }
        if let Some(step) = &self.site
            && !step.valid(before)
        {
            return false;
        }
        let Some(new) = &self.new else {
            return self.data.is_none() && before.is_some() && self.site.is_some();
        };
        let (Some(data), Some(app)) = (&self.data, &new.app) else {
            return false;
        };
        if new.state != State::Active
            || app.id != data.id
            || !new.valid()
            || matches!(&data.database, Some(DatabaseStep::Migrate(digest)) if !is_sha256(digest) || data.owner.is_none())
        {
            return false;
        }
        if self.site.is_none() {
            return data.database.is_some()
                && before == Some(app)
                && self
                    .before
                    .as_ref()
                    .is_some_and(|record| record.state == State::Unavailable);
        }
        app.package.is_some()
            && before.is_none_or(|old| {
                old.id == app.id
                    && !old.version.cmp_precedence(&app.version).is_eq()
                    && (old.publisher().is_none() || old.publisher() == app.publisher())
            })
    }

    fn encode(&self) -> Result<String> {
        if !self.valid() {
            return Err(invalid_journal());
        }
        encode_record(JOURNAL, self)
    }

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

/// A single, separately confirmed data deletion. The nonce binds its private
/// record to a marker that moves with the directory.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Deletion {
    pub id: PackageId,
    pub target: files::DirectoryId,
    pub token: String,
    pub cleared: bool,
}

pub struct Records {
    folder: PathBuf,
}

/// Only the engine's intent. Backup owns the validated exchange plan and
/// decides commit versus rollback using the deployment publication point.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Restore {
    pub plugin_digest: String,
    pub settings_path: PathBuf,
    /// Absence of a deployment must be deliberate. Losing the file of an
    /// application between exchange and restart must never publish its code.
    deployment: RestoredSite,
    /// Only present until we have observed the result of the exchange.
    pending: Option<Exchange>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Exchange {
    previous: Option<files::DirectoryId>,
    target: RestoreTarget,
}

/// Only the identity of the preview. Never persist a confirmation or secrets.
#[derive(Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "kebab-case")]
pub enum RestoreTarget {
    Static,
    App { app: RestoredApp },
    AppData,
}

#[derive(Serialize, Deserialize)]
pub struct RestoredApp {
    id: PackageId,
    version: Version,
    publisher: Option<PublisherKey>,
    plugins: Vec<PackageId>,
}

impl RestoreTarget {
    fn matches(&self, deployment: Option<&Deployment>) -> bool {
        match (self, deployment) {
            (Self::Static, None) => true,
            (Self::App { app }, Some(record)) => record.app.as_ref().is_some_and(|approved| {
                approved.id == app.id
                    && approved.version == app.version
                    && approved.publisher() == app.publisher.as_ref()
                    && approved.plugins.keys().eq(&app.plugins)
            }),
            // Data-only restores must leave the original deployment intact.
            _ => false,
        }
    }
}

fn site_id(site: &Path) -> Result<Option<files::DirectoryId>> {
    match files::DirectoryId::read(site) {
        Ok(id) => Ok(Some(id)),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(failed("Cannot identify the restore site")(error)),
    }
}

#[derive(PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
enum RestoredSite {
    Static,
    Application(String),
}

fn unexpected_restore() -> crate::plugins::failure::CallError {
    refuse(
        code::UNAVAILABLE,
        "Unexpected application change during restore",
    )
}

fn encode_record(name: &str, record: &impl Serialize) -> Result<String> {
    let text = toml::to_string(record).map_err(failed("The record could not be written"))?;
    if u64::try_from(text.len()).unwrap_or(u64::MAX) > MAX_BYTES {
        return Err(refuse(
            code::UNAVAILABLE,
            format!("runtime/app/{name} would be too large"),
        ));
    }
    Ok(text)
}

impl Records {
    pub fn new(data_dir: &Path) -> Self {
        Self {
            folder: layout::app_runtime(data_dir),
        }
    }

    /// Whether anything says that this site is not static. Errors count as yes.
    pub fn is_static(&self) -> bool {
        if self.check_parents().is_err() {
            return false;
        }
        [RECORD, JOURNAL, RESTORE].iter().all(|name| {
            matches!(
                std::fs::symlink_metadata(self.folder.join(name)),
                Err(error) if error.kind() == io::ErrorKind::NotFound
            )
        })
    }

    pub(super) fn check_parents(&self) -> Result<()> {
        files::check_dirs(&self.folder, 2).map_err(failed("Unsafe application journal directory"))
    }

    fn read<T: for<'de> Deserialize<'de>>(&self, name: &str) -> Result<Option<T>> {
        self.check_parents()?;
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
        self.write_text(name, &encode_record(name, value)?)
    }

    fn write_text(&self, name: &str, text: &str) -> Result<()> {
        self.check_parents()?;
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
        if self.restore()?.is_some() {
            return Err(refuse(
                code::UNAVAILABLE,
                "Restore pending. Start RustHost to recover and check activation",
            ));
        }
        self.restored_deployment()
    }

    fn restored_deployment(&self) -> Result<Option<Deployment>> {
        let deployment = self.read::<Deployment>(RECORD)?;
        if deployment
            .as_ref()
            .is_some_and(|record| record.state == State::Restoring)
        {
            return Err(refuse(
                code::UNAVAILABLE,
                "Restore interrupted. Run rusthost-backup.recover with RustHost stopped",
            ));
        }
        if deployment.as_ref().is_some_and(|record| !record.valid()) {
            return Err(refuse(
                code::UNAVAILABLE,
                "the application deployment record is inconsistent",
            ));
        }
        Ok(deployment)
    }

    pub fn restore(&self) -> Result<Option<Restore>> {
        self.read(RESTORE)
    }

    fn restored_site(deployment: Option<&Deployment>) -> Result<RestoredSite> {
        match deployment {
            Some(record) => Ok(RestoredSite::Application(sha256(
                encode_record(RECORD, record)?.as_bytes(),
            ))),
            None => Ok(RestoredSite::Static),
        }
    }

    pub(crate) fn begin_restore(
        &self,
        plugin_digest: String,
        settings_path: PathBuf,
        site: &Path,
        target: RestoreTarget,
    ) -> Result<()> {
        if self.restore()?.is_some() || self.journal()?.is_some() || self.deletion()?.is_some() {
            return Err(refuse(
                code::UNAVAILABLE,
                "Finish the previous change before restoring",
            ));
        }
        self.write(
            RESTORE,
            &Restore {
                plugin_digest,
                settings_path,
                deployment: Self::restored_site(self.restored_deployment()?.as_ref())?,
                pending: Some(Exchange {
                    previous: site_id(site)?,
                    target,
                }),
            },
        )
    }

    /// A lost reply is ambiguous. Accept either the untouched previous pair,
    /// or a new site matching the verified preview. A missing record alone
    /// is never enough to switch an application to static hosting.
    pub(crate) fn published(&self, mut restore: Restore, site: &Path) -> Result<()> {
        let Some(exchange) = restore.pending.take() else {
            return self.check_restore(&restore);
        };
        let deployment = self.restored_deployment()?;
        let current = Self::restored_site(deployment.as_ref())?;
        let folder = site_id(site)?;
        let valid = if folder == exchange.previous {
            current == restore.deployment
        } else {
            folder.is_some() && exchange.target.matches(deployment.as_ref())
        };
        if !valid || self.journal()?.is_some() || self.deletion()?.is_some() {
            return Err(unexpected_restore());
        }
        restore.deployment = current;
        self.write(RESTORE, &restore)
    }

    /// No exchange started, or Backup put the original site back.
    pub(crate) fn discard_unchanged(&self, mut restore: Restore, site: &Path) -> Result<()> {
        if let Some(exchange) = restore.pending.take()
            && site_id(site)? != exchange.previous
        {
            return Err(unexpected_restore());
        }
        self.finish_restore(&restore)
    }

    fn check_restore(&self, restore: &Restore) -> Result<()> {
        if restore.pending.is_some()
            || Self::restored_site(self.restored_deployment()?.as_ref())? != restore.deployment
            || self.journal()?.is_some()
            || self.deletion()?.is_some()
        {
            return Err(unexpected_restore());
        }
        Ok(())
    }

    pub fn finish_restore(&self, restore: &Restore) -> Result<()> {
        self.check_restore(restore)?;
        self.remove(RESTORE)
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
        let record = self.load()?;
        if journal.is_committed(record.as_ref()) {
            Ok(true)
        } else if record == journal.before {
            Ok(false)
        } else {
            Err(invalid_journal())
        }
    }

    pub(super) fn retired(&self, journal: &Journal) -> Result<PathBuf> {
        Ok(self.retired_folder(&sha256(journal.encode()?.as_bytes())))
    }

    fn retired_folder(&self, digest: &str) -> PathBuf {
        self.folder
            .join("staging")
            .join(format!("retired-{digest}"))
    }

    pub fn journal(&self) -> Result<Option<Journal>> {
        let Some(journal) = self.read::<Journal>(JOURNAL)? else {
            return Ok(None);
        };
        let expected = sha256(journal.encode()?.as_bytes());
        let mut folder = self.folder.join("rollback");
        if !files::check_dir(&folder).map_err(failed("Unsafe journal rollback directory"))? {
            // Retirement can be interrupted between the rename and removing
            // the journal. Trust only the exact matching receipt.
            folder = self.retired_folder(&expected);
            files::check_dirs(&folder, 2).map_err(failed("Unsafe retired rollback directory"))?;
        }
        let receipt = files::read_bounded(&folder.join(RECEIPT), 64)
            .map_err(failed("The journal rollback receipt could not be read"))?;
        if receipt != expected.as_bytes() {
            return Err(invalid_journal());
        }
        Ok(Some(journal))
    }

    pub fn save_journal(&self, journal: &Journal) -> Result<()> {
        // A partial restore must not pair a journal with unrelated rollback
        // files. This is a consistency check, not authentication of a backup.
        let text = journal.encode()?;
        let digest = sha256(text.as_bytes());
        let receipt = self.folder.join("rollback").join(RECEIPT);
        files::publish_new(&receipt, digest.as_bytes())
            .map_err(failed("The journal receipt could not be written"))?;
        self.write_text(JOURNAL, &text)
    }

    pub(super) fn deletion(&self) -> Result<Option<Deletion>> {
        self.read(DELETION)
    }

    pub(super) fn save_deletion(&self, deletion: &Deletion) -> Result<()> {
        self.write(DELETION, deletion)
    }

    pub(super) fn clear_deletion(&self) -> Result<()> {
        self.remove(DELETION)
    }

    pub fn clear_journal(&self) -> Result<()> {
        self.remove(JOURNAL)
    }
}
