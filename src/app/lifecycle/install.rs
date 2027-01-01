//! Installing, updating and downgrading an application from a package.
//!
//! `prepare_package` checks a package and unpacks it next to the site, changes
//! nothing that is served, and describes it. `approve_package` accepts exactly
//! that package for exactly the installed version.

use std::{
    collections::BTreeSet,
    path::{Path, PathBuf},
    sync::Arc,
    time::{Duration, Instant},
};

use rusthost_package::{
    Error as PackageError, Version,
    app::{AppFolder, AppPackage, Edits, edits, edits_to_keep},
    container::Work,
    signature::PublisherKey,
};
use serde::{Deserialize, Serialize};
use tokio_util::sync::CancellationToken;

use super::{
    activate::{Configured, Host, Shown},
    site_folder::{self, Content},
    switch::site_step,
};
use crate::app::{
    data::{AppData, Owner},
    record::{Approved, Declaration, Deployment, Dropped, FromPackage, SiteStep},
    views::{AppPlan, ChangeKind, PlannedPackage, SetAside},
};
use crate::{
    platform::storage::{files, layout},
    plugins::{
        endpoint::random_name,
        failure::{
            CONFLICT, CallError, NOT_FOUND, NOT_TRUSTED, Result, code, failed, invalid_package,
            refuse,
        },
        installation::{
            install::{Phase, StagingFolder, blocking},
            sources::show_key,
        },
        plugin::lock,
        remove_dir,
    },
};

/// An unpacked package is deleted if nobody approves it for this long. One that
/// was found in the site folder waits until `RustHost` stops.
const MAX_AGE: Duration = Duration::from_mins(10);
const MAX_LISTED: usize = 50;

/// A package file, and what the operator wants to do with it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppPackageRequest {
    pub file: PathBuf,
    pub kind: ChangeKind,
    /// A publisher whose application the operator accepts with the approval.
    #[serde(default)]
    pub trust_key: Option<PublisherKey>,
}

/// New code that waits next to the site. The folder is deleted with the last
/// copy of this.
#[derive(Clone)]
pub struct Staged {
    pub(super) folder: Arc<StagingFolder>,
    pub code: PathBuf,
    pub step: SiteStep,
}

/// A package that waits for its approval.
pub struct Prepared {
    created: Instant,
    staged: Staged,
    from: FromPackage,
    /// What was installed when it was checked.
    basis: Option<Deployment>,
    /// Derived from the validated manifest, including the presence of a runtime.
    static_drop: bool,
}

/// Who signed a package, and what that proves.
struct Signer {
    key: Option<PublisherKey>,
    trust: String,
    warnings: Vec<String>,
}

pub(super) fn cancelled() -> CallError {
    refuse(code::CANCELLED, "cancelled. Nothing changed")
}

/// Report real progress under one sentence, and end the work when it is
/// cancelled.
pub fn watch<'a>(phase: &'a Phase, cancel: &'a CancellationToken, text: &'a str) -> Work<'a> {
    phase(text.to_owned(), None);
    let mut percent = 0;
    Work::new(move |done, total| {
        let now = done.saturating_mul(100) / total.max(1);
        if now > percent {
            percent = now;
            let fraction = u32::try_from(now.min(100)).unwrap_or(100);
            phase(text.to_owned(), Some(f64::from(fraction) / 100.0));
        }
        !cancel.is_cancelled()
    })
}

/// An error of work on a package that may have been cancelled.
pub fn package_error(cancel: &CancellationToken, error: PackageError) -> CallError {
    if cancel.is_cancelled() {
        cancelled()
    } else {
        invalid_package(error)
    }
}

/// Whether a package may replace the installed application. Its manifest alone
/// says what it is, not the name of its file.
fn check_replacement(package: &AppPackage, kind: ChangeKind, before: &Approved) -> Result<()> {
    let manifest = &package.manifest;
    if manifest.id != before.id {
        return Err(refuse(
            CONFLICT,
            format!(
                "this package is for {}, but {} is installed. Remove the installed application \
                 before switching to a different one",
                manifest.id, before.id
            ),
        ));
    }
    if let Some(installed) = &before.package
        && installed.update_source != manifest.update_source
    {
        return Err(refuse(
            NOT_TRUSTED,
            "the update source differs from the installed package. Use a package with the approved source",
        ));
    }
    let problem = match (kind, manifest.version.cmp_precedence(&before.version)) {
        (_, std::cmp::Ordering::Equal) => {
            format!("{} {} is already installed", before.id, before.version)
        }
        (ChangeKind::Update, std::cmp::Ordering::Less) => format!(
            "version {} is older than the installed version ({}). Use Downgrade to install it",
            manifest.version, before.version
        ),
        (ChangeKind::Downgrade, std::cmp::Ordering::Greater) => format!(
            "version {} is newer than the installed version ({}). Use Update to install it",
            manifest.version, before.version
        ),
        _ => return Ok(()),
    };
    Err(refuse(CONFLICT, problem))
}

/// Removal keeps the last writer of the data even after the site is empty.
fn change_versions(
    kind: ChangeKind,
    package: &AppPackage,
    installed: Option<&Approved>,
    retained: Option<&Owner>,
) -> Result<(ChangeKind, Option<Version>)> {
    if let Some(app) = installed {
        return Ok((kind, Some(app.version.clone())));
    }
    if let Some(owner) = retained
        && package
            .manifest
            .version
            .cmp_precedence(&owner.version)
            .is_lt()
    {
        return Ok((ChangeKind::Downgrade, Some(owner.version.clone())));
    }
    if kind == ChangeKind::Downgrade {
        return Err(refuse(
            CONFLICT,
            "a downgrade requires an installed version or data from a newer version",
        ));
    }
    Ok((kind, None))
}

impl Host {
    /// A new folder below `runtime/app/staging/`, on the filesystem of the site.
    pub(super) fn staging_folder(&self) -> Result<StagingFolder> {
        let name = random_name(6).map_err(failed("The change could not be named"))?;
        let folder = layout::app_runtime(self.data_dir())
            .join("staging")
            .join(name);
        StagingFolder::create(folder).map_err(failed("The staging folder could not be created"))
    }

    /// Delete what an earlier run left behind.
    pub(super) async fn clean_up(self: &Arc<Self>) {
        let host = Arc::clone(self);
        let cleaned = blocking(move || {
            host.records.check_parents()?;
            if host.records.journal()?.is_some() {
                // Keep every copy until the interrupted change is understood.
                return Ok(());
            }
            remove_dir(&layout::app_runtime(host.data_dir()).join("staging"))
                .map_err(failed("Old staging folders could not be deleted"))?;
            host.finish_deletions()
        });
        if let Err(error) = cleaned.await {
            log::warn!("{}", error.message);
        }
    }

    /// Forget a package that nobody approved.
    pub(super) fn discard_old(&self) {
        drop(lock(&self.shown).take_if(|shown| {
            shown.package.as_ref().is_some_and(|package| {
                package.staged.step.dropped.is_none() && package.created.elapsed() >= MAX_AGE
            })
        }));
    }

    /// Release the review lock before removing the private stage. A package
    /// file in the site folder stays there. Runs on a blocking worker.
    pub(super) fn discard(&self, plan: Option<&str>) -> Result<bool> {
        let waiting = lock(&self.shown).take_if(|shown| {
            shown.package.is_some() && plan.is_none_or(|id| shown.plan.plan == id)
        });
        let Some(package) = waiting.and_then(|shown| shown.package) else {
            return Ok(false);
        };
        if let Some(folder) = Arc::into_inner(package.staged.folder) {
            folder
                .remove()
                .map_err(failed("Cannot remove staged application files"))?;
        }
        Ok(true)
    }

    /// Wait for readers of the reviewed package before acknowledging discard.
    pub async fn discard_review(self: &Arc<Self>, plan: String) -> Result<()> {
        let _changes = self.changes.lock().await;
        let host = Arc::clone(self);
        blocking(move || host.discard(Some(&plan)).map(drop)).await
    }

    /// The package that waits in a site without an application, described as it
    /// is now: what it lacked may be there. The plan keeps its name only if
    /// nothing but its problems is different, so nobody approves something else
    /// than was shown.
    ///
    /// # Errors
    /// A package that was changed or is not trusted any more is deleted.
    pub(super) fn waiting_plan(&self) -> Result<Option<AppPlan>> {
        let Some((plan, waiting)) = self.waiting_package()? else {
            return Ok(None);
        };
        let mut now = self.describe(
            &waiting.folder,
            None,
            waiting.owner,
            Some(ChangeKind::Install),
        )?;
        let mut current = lock(&self.shown);
        let Some(shown) = current.as_mut().filter(|shown| shown.plan.plan == plan) else {
            return Ok(None);
        };
        // Saved settings alone are no data of an earlier installation.
        now.plan.keeps_data = shown.plan.keeps_data;
        now.plan.package.clone_from(&shown.plan.package);
        let name = std::mem::replace(&mut now.plan.plan, shown.plan.plan.clone());
        shown.plan.problems.clone_from(&now.plan.problems);
        if now.plan != shown.plan || now.plugins != shown.plugins {
            now.plan.plan = name;
        }
        shown.plan = now.plan;
        shown.plugins = now.plugins;
        let plan = shown.plan.clone();
        drop(current);
        Ok(Some(plan))
    }

    /// Read the same non-expired, checked stage for a preview and its settings.
    pub(super) fn waiting_package(&self) -> Result<Option<(String, Configured)>> {
        self.discard_old();
        if !self.records.is_static() {
            return Ok(None);
        }
        let found = lock(&self.shown).as_ref().and_then(|shown| {
            let package = shown.package.as_ref()?;
            Some((
                shown.plan.plan.clone(),
                package.staged.clone(),
                package.from.clone(),
                shown.owner.clone(),
            ))
        });
        let Some((plan, staged, from, owner)) = found else {
            return Ok(None);
        };
        let checked = self.check_staged(&staged, &from);
        drop(staged);
        let folder = match checked {
            Ok(folder) => folder,
            Err(error) => {
                self.discard(Some(&plan))?;
                return Err(error);
            }
        };
        let data = self.data(&folder.manifest.id);
        Ok(Some((
            plan,
            Configured {
                folder,
                data,
                publisher: from.publisher,
                owner,
            },
        )))
    }

    /// Check a package, unpack it next to the site and describe it.
    pub async fn prepare_package(
        self: &Arc<Self>,
        request: AppPackageRequest,
        phase: Phase,
        cancel: &CancellationToken,
    ) -> Result<AppPlan> {
        let _changes = self.changes.lock().await;
        let (host, cancel) = (Arc::clone(self), cancel.clone());
        blocking(move || {
            host.recover()?;
            let dropped = host.dropped_name(&request)?;
            host.stage(&request, dropped, &phase, &cancel, None)
        })
        .await
    }

    /// The only package in a site that holds nothing else.
    pub(super) fn prepare_dropped(
        &self,
        phase: &Phase,
        cancel: &CancellationToken,
    ) -> Result<AppPlan> {
        let mut names = self.packages_in_site()?.unwrap_or_default();
        let (Some(name), true) = (names.pop(), names.is_empty()) else {
            return Err(refuse(
                CONFLICT,
                "more than one package found. Leave only the package you want in the site folder",
            ));
        };
        let request = AppPackageRequest {
            file: self.site_root().join(&name),
            kind: ChangeKind::Install,
            trust_key: None,
        };
        self.stage(&request, Some(name), phase, cancel, None)
    }

    /// Whether a new application may be installed, and which file in `site/` it
    /// comes from.
    fn dropped_name(&self, request: &AppPackageRequest) -> Result<Option<String>> {
        if request.kind == ChangeKind::Update
            || (request.kind == ChangeKind::Downgrade && !self.records.is_static())
        {
            return Ok(None);
        }
        if !self.records.is_static() {
            return Err(refuse(
                CONFLICT,
                "an application is already installed. Update it or remove it first",
            ));
        }
        let content = site_folder::content(&self.site_root())
            .map_err(failed("The site folder could not be read"))?;
        match content {
            Content::Empty => Ok(None),
            Content::Packages(names) => match names.as_slice() {
                [name] if is_same_file(&self.site_root().join(name), &request.file) => {
                    Ok(Some(name.clone()))
                }
                _ => Err(refuse(
                    CONFLICT,
                    format!(
                        "the site folder contains {}. Move other packages out of the folder \
                         before installing",
                        names.join(", ")
                    ),
                )),
            },
            Content::Other => Err(refuse(
                CONFLICT,
                "the site folder has content. Move your files to another folder before installing",
            )),
        }
    }

    pub(super) fn stage(
        &self,
        request: &AppPackageRequest,
        dropped: Option<String>,
        phase: &Phase,
        cancel: &CancellationToken,
        release: Option<&super::updates::Release>,
    ) -> Result<AppPlan> {
        // Only one waits at a time. Its folder is deleted here.
        self.discard(None)?;
        self.recover()?;
        let basis = self.current_record()?;
        let before = basis.as_ref().and_then(|record| record.app.clone());
        if before.is_none() && (request.kind == ChangeKind::Update || basis.is_some()) {
            return Err(refuse(
                NOT_FOUND,
                "no application is installed. Install one before changing versions",
            ));
        }
        let limits = self.limits();
        let mut work = watch(phase, cancel, "Checking the package");
        let package = AppPackage::open(&request.file, &limits, &mut work)
            .map_err(|error| package_error(cancel, error))?;
        drop(work);
        if let Some(before) = &before {
            check_replacement(&package, request.kind, before)?;
        }
        let signer = self.judge(&package, before.as_ref(), request.trust_key.as_ref())?;
        if let Some(release) = release
            && (release.version != package.manifest.version
                || before.as_ref().and_then(Approved::publisher) != signer.key.as_ref())
        {
            return Err(refuse(
                NOT_TRUSTED,
                "the package version or publisher differs from the reviewed update. Use manual review for a publisher change",
            ));
        }
        let data = self.data(&package.manifest.id);
        // An update may add a signature, but the data has one owner until then.
        let owner = before
            .as_ref()
            .map_or(signer.key.as_ref(), Approved::publisher);
        let owner = self.ownership(&package.manifest.id, owner)?;

        let (kind, previous) =
            change_versions(request.kind, &package, before.as_ref(), owner.as_ref())?;
        let staged = self.unpack(&package, before.as_ref(), dropped, phase, cancel)?;
        let from = FromPackage {
            update_source: package.manifest.update_source.clone(),
            digest: package.digest(),
            publisher: signer.key.clone(),
        };
        let folder = self.reviewed(&staged.code, &from)?;
        // A dropped component waits for explicit approval even to compile.
        if staged.step.dropped.is_none() {
            phase("Checking the handler".to_owned(), None);
            drop(self.compile(&folder, None)?);
        }
        let manifest = &folder.manifest;
        let static_drop = kind == ChangeKind::Install
            && manifest.update_source.is_none()
            && manifest.module.is_none()
            && manifest.capabilities.is_empty()
            && manifest.plugins.is_empty()
            && manifest.routes.is_empty()
            && manifest.tasks.is_empty();
        data.recheck(owner.as_ref())?;
        let migrations = self.package_migrations(&folder, &data, kind, before.as_ref())?;
        if cancel.is_cancelled() {
            return Err(cancelled());
        }
        let mut shown = self.describe(&folder, before.as_ref(), owner, Some(kind))?;
        let mut planned = PlannedPackage {
            kind,
            digest: package.digest(),
            size: package.size(),
            publisher: signer.key.clone(),
            trust: signer.trust,
            from: previous,
            replaces_installed: before.is_some(),
            added: Vec::new(),
            removed: Vec::new(),
            migrations,
            edited: Vec::new(),
            warnings: signer.warnings,
        };
        self.review_change(
            &mut planned,
            &folder,
            before.as_ref(),
            shown.plan.keeps_data,
        )?;
        shown.plan.package = Some(planned);
        shown.package = Some(Prepared {
            created: Instant::now(),
            staged,
            from,
            static_drop,
            basis,
        });
        let plan = shown.plan.clone();
        *lock(&self.shown) = Some(shown);
        Ok(plan)
    }

    fn review_change(
        &self,
        planned: &mut PlannedPackage,
        folder: &AppFolder,
        before: Option<&Approved>,
        keeps_data: bool,
    ) -> Result<()> {
        if let Some(source) = &folder.manifest.update_source {
            planned.warnings.push(format!(
                "Update source: {source}. Only an explicit check or download contacts this source"
            ));
        }
        if let Some(before) = before {
            self.compare(planned, folder, before)?;
        } else if let Some(version) = &planned.from {
            planned.warnings.push(format!(
                "The kept data was last used by version {version}. Downgrading won’t reverse migrations. The older version may misread or damage this data. Back up your data before downgrading"
            ));
        } else if keeps_data {
            planned
                .warnings
                .push("This application will reuse data from an earlier installation".to_owned());
        }
        Ok(())
    }

    fn unpack(
        &self,
        package: &AppPackage,
        before: Option<&Approved>,
        dropped: Option<String>,
        phase: &Phase,
        cancel: &CancellationToken,
    ) -> Result<Staged> {
        files::create_dir_all(&self.site_root())
            .map_err(failed("The site folder could not be created"))?;
        let staging = Arc::new(self.staging_folder()?);
        site_folder::check_movable(&self.site_root(), staging.path())
            .map_err(|problem| refuse(code::UNAVAILABLE, problem))?;
        self.check_room(package.size(), "the unpacked application needs")?;
        let staged = Staged {
            code: staging.path().join("site"),
            folder: staging,
            step: self.new_step(before, dropped)?,
        };
        let mut work = watch(phase, cancel, "Staging the application package");
        package
            .unpack(&staged.code, &mut work)
            .map_err(|error| package_error(cancel, error))?;
        drop(work);
        Ok(staged)
    }

    fn package_migrations(
        &self,
        folder: &AppFolder,
        data: &AppData,
        kind: ChangeKind,
        before: Option<&Approved>,
    ) -> Result<usize> {
        // Even a version without a handler must be able to adopt retained
        // data. A downgrade must also keep the installed schema.
        let migrations =
            if before.is_none_or(|app| kind == ChangeKind::Downgrade && app.schema > 0) {
                self.new_migrations(folder, data)
            } else {
                self.check_database(folder, data)
            }
            .map_err(|error| explain_schema(kind, error))?;
        if kind == ChangeKind::Downgrade && migrations > 0 {
            return Err(refuse(
                code::INCOMPATIBLE,
                "the older version requires different migrations. A downgrade must keep \
                 the current database schema",
            ));
        }
        Ok(migrations)
    }

    fn new_step(&self, before: Option<&Approved>, dropped: Option<String>) -> Result<SiteStep> {
        if dropped
            .as_deref()
            .is_some_and(|name| !site_folder::drop_name(name))
        {
            return Err(refuse(CONFLICT, "invalid dropped package name"));
        }
        let mut step = site_step(before, &self.site_root())?;
        step.dropped = dropped.map(|name| Dropped {
            kept_as: format!("{}-{name}", step.aside),
            name,
        });
        Ok(step)
    }

    /// Decide who made a package.
    ///
    /// # Errors
    /// Refuses a wrong signature, a revoked key, an unknown publisher, and any
    /// other publisher than the one of the installed version.
    fn judge(
        &self,
        package: &AppPackage,
        before: Option<&Approved>,
        trust_key: Option<&PublisherKey>,
    ) -> Result<Signer> {
        let id = &package.manifest.id;
        let installed = before.and_then(Approved::publisher);
        if !package.is_signed() {
            if let Some(key) = installed {
                return Err(refuse(
                    NOT_TRUSTED,
                    format!(
                        "the installed {id} is signed by {}, and this package is not signed",
                        show_key(key)
                    ),
                ));
            }
            return Ok(Signer {
                key: None,
                trust: "Unsigned".to_owned(),
                warnings: vec![if before.is_some() {
                    "Both versions are unsigned. RustHost can’t verify that they came from \
                     the same publisher"
                        .to_owned()
                } else {
                    "Checksums match, but this unsigned package has no verified publisher"
                        .to_owned()
                }],
            });
        }
        let claimed = package.claimed_key_id();
        let sources = self.engine.sources()?;
        let mut known = claimed
            .as_deref()
            .map_or_else(Vec::new, |short_id| sources.candidates(short_id));
        known.extend(installed.cloned());
        known.extend(trust_key.cloned());
        let signer = known
            .iter()
            .find(|key| package.verify_signature(key).is_ok());
        let Some(key) = signer else {
            let is_unknown = !known
                .iter()
                .any(|key| key.short_id().is_some() && key.short_id() == claimed);
            return Err(refuse(
                NOT_TRUSTED,
                if is_unknown {
                    format!(
                        "{id} lists an unknown publisher (key ID {}). To verify the signature, \
                         provide the full public key from a trusted source",
                        claimed.as_deref().unwrap_or("(unreadable)")
                    )
                } else {
                    format!("the signature of {id} is not valid")
                },
            ));
        };
        sources.check_signer(id, key)?;
        drop(sources);
        match installed {
            Some(installed) if installed != key => Err(refuse(
                NOT_TRUSTED,
                format!(
                    "signing keys differ. Installed {id} key: {}. Package key: {}",
                    show_key(installed),
                    show_key(key)
                ),
            )),
            Some(_) => Ok(Signer {
                key: Some(key.clone()),
                trust: "Signature verified with the installed version’s key".to_owned(),
                warnings: Vec::new(),
            }),
            None => Ok(Signer {
                key: Some(key.clone()),
                trust: "Signature verified. Future versions must use this key".to_owned(),
                warnings: before
                    .map(|_unsigned| {
                        "The installed version is unsigned. RustHost can’t verify that it \
                         came from this publisher"
                            .to_owned()
                    })
                    .into_iter()
                    .collect(),
            }),
        }
    }

    /// Say what changes for somebody who has `before` installed.
    fn compare(
        &self,
        planned: &mut PlannedPackage,
        folder: &AppFolder,
        before: &Approved,
    ) -> Result<()> {
        let version = &folder.manifest.version;
        let (old, new) = (
            grants(&before.declaration),
            grants(&Declaration::of(&folder.manifest)),
        );
        planned.added = new.difference(&old).cloned().collect();
        planned.removed = old.difference(&new).cloned().collect();
        // The installed folder may be damaged, which is a reason to update.
        if let Ok(installed) = self.inspect(Some(before))
            && installed.manifest.id == before.id
        {
            let (old, new) = (features(&installed), features(folder));
            planned.removed.extend(old.difference(&new).cloned());
        }
        planned.edited = match &before.package {
            None => vec!["The entire unpacked application folder".to_owned()],
            Some(package) => {
                let found = edits_to_keep(&self.site_root(), &package.digest)
                    .map_err(failed("The installed application could not be read"))?;
                if found.is_unknown {
                    vec![
                        "The entire folder because package.sums differs from the installed copy"
                            .to_owned(),
                    ]
                } else {
                    shorten(&found.changed)
                }
            }
        };
        if planned.kind == ChangeKind::Downgrade {
            planned.warnings.push(format!(
                "Downgrading won’t reverse database migrations. RustHost can’t verify that \
                 {version} can read data saved by {}. Back up your data before downgrading",
                before.version
            ));
        } else if planned.migrations > 0 {
            planned.warnings.push(format!(
                "This update changes the database. You won’t be able to downgrade to {}. \
                 Back up your data first. Before migrating an existing database, RustHost \
                 makes a temporary copy for recovery if the update fails",
                before.version
            ));
        }
        self.ownership(&before.id, before.publisher())?;
        let unused = self.data(&before.id).settings()?.unused(folder);
        if !unused.is_empty() {
            planned.warnings.push(format!(
                "Version {version} keeps these settings but ignores them: {}",
                unused.join(", ")
            ));
        }
        Ok(())
    }

    /// Replace the site with what the operator was shown.
    pub(super) async fn approve_package(
        self: &Arc<Self>,
        shown: Shown,
        package: Prepared,
        without: BTreeSet<String>,
        phase: &Phase,
        cancel: &CancellationToken,
    ) -> Result<Option<SetAside>> {
        phase("Checking the application".to_owned(), None);
        let (shown, package) = (Arc::new(shown), Arc::new(package));
        let host = Arc::clone(self);
        let (seen, checked) = (Arc::clone(&shown), Arc::clone(&package));
        let checks = blocking(move || {
            let folder = host.check_again(&checked)?;
            let staged = checked.staged.clone();
            let mut approved = host.approval(&folder, &seen, &without)?;
            approved.package = Some(checked.from.clone());
            Ok((folder, approved, staged))
        });
        let ready = async {
            let (folder, approved, staged) = checks.await?;
            let ready = self
                .prepare(folder, approved, shown.owner.clone(), Some(staged))
                .await?;
            if cancel.is_cancelled() {
                return Err(cancelled());
            }
            Ok(ready)
        };
        match ready.await {
            Ok(ready) => {
                // It cannot be approved twice.
                drop((shown, package));
                self.switch(ready, Arc::clone(phase)).await
            }
            Err(error) => {
                // Nothing was changed. After a missing setting or plugin was
                // added, the same approval can be given again.
                if let (Ok(mut shown), Ok(package)) =
                    (Arc::try_unwrap(shown), Arc::try_unwrap(package))
                {
                    shown.package = Some(package);
                    lock(&self.shown).get_or_insert(shown);
                }
                Err(error)
            }
        }
    }

    /// Whether everything is still as it was shown.
    fn check_again(&self, package: &Prepared) -> Result<AppFolder> {
        let out_of_date = || {
            refuse(
                CONFLICT,
                "the site was changed after the preview. Review the package again",
            )
        };
        self.recover()?;
        let is_same = match (self.current_record()?, &package.basis) {
            (None, None) => self.records.is_static(),
            // That it could not run is no reason against an update.
            (Some(now), Some(then)) => now.app == then.app,
            _ => false,
        };
        if !is_same {
            return Err(out_of_date());
        }
        if package.basis.is_none() {
            let content = site_folder::content(&self.site_root())
                .map_err(failed("The site folder could not be read"))?;
            let is_as_shown = match (&content, &package.staged.step.dropped) {
                (Content::Empty, None) => true,
                (Content::Packages(names), Some(dropped)) => {
                    names.iter().eq(std::iter::once(&dropped.name))
                }
                _ => false,
            };
            if !is_as_shown {
                return Err(out_of_date());
            }
        }
        self.check_staged(&package.staged, &package.from)
    }

    /// Whether the unpacked files are those of the package, and its publisher is
    /// still trusted.
    fn check_staged(&self, staged: &Staged, from: &FromPackage) -> Result<AppFolder> {
        let found = edits(&staged.code, &from.digest)
            .map_err(failed("The unpacked package could not be read"))?;
        if found != Edits::default() {
            return Err(refuse(
                CONFLICT,
                "the unpacked package was changed after the preview. Review the package again",
            ));
        }
        let folder = self.reviewed(&staged.code, from)?;
        if let Some(key) = &from.publisher {
            self.engine
                .sources()?
                .check_signer(&folder.manifest.id, key)?;
        }
        Ok(folder)
    }

    /// At the start of `RustHost`: look for a package in a site without an
    /// application. It is installed at once only if it asks for nothing.
    pub(super) async fn take_dropped(self: &Arc<Self>) {
        let host = Arc::clone(self);
        let silent: Phase = Arc::new(|_, _| {});
        let phase = Arc::clone(&silent);
        let found = blocking(move || {
            let names = site_folder::packages(&host.site_root())
                .map_err(failed("The site folder could not be read"))?;
            if names.is_empty() {
                return Ok(None);
            }
            if host.packages_in_site()?.is_none() {
                return Err(refuse(
                    CONFLICT,
                    "the site folder has other content. Move it elsewhere before installing",
                ));
            }
            host.prepare_dropped(&phase, &CancellationToken::new())
                .map(Some)
        });
        let plan = match found.await {
            Ok(None) => return,
            Ok(Some(plan)) => plan,
            Err(error) => {
                self.report_dropped(&format!(
                    "The package in the site folder was not installed: {}",
                    error.message
                ));
                return;
            }
        };
        let name = format!("{} {} ({})", plan.name, plan.version, plan.id);
        let automatic = lock(&self.shown).as_ref().is_some_and(|shown| {
            shown.plan.plan == plan.plan
                && shown
                    .package
                    .as_ref()
                    .is_some_and(|package| package.static_drop)
        });
        if !automatic || !plan.problems.is_empty() || plan.keeps_data {
            log::warn!("{name} waits for approval");
            say(&format!(
                "\nAn application in the site folder waits for your approval. The site is as \
                 before.\n\n{}\nUse the same --data-dir or --config as this server.\n    \
                 rusthost-engine app approve\n    rusthost-engine app cancel\n\
                 Cancelling keeps the archive. Move it out of the site folder before restarting.\n",
                crate::management::app_text::plan(&plan)
            ));
            return;
        }
        let shown = lock(&self.shown).take();
        let Some((mut shown, package)) = shown.and_then(|mut shown| {
            let package = shown.package.take()?;
            Some((shown, package))
        }) else {
            return;
        };
        shown.package = None;
        let never = CancellationToken::new();
        let installed = self.approve_package(shown, package, BTreeSet::new(), &silent, &never);
        match installed.await {
            Ok(_) => log::info!("{name} was installed from the site folder"),
            Err(error) => {
                self.report_dropped(&format!("{name} was not installed: {}", error.message));
            }
        }
    }

    fn report_dropped(&self, message: &str) {
        log::error!("{message}");
        *lock(&self.problem) = Some(message.to_owned());
        say(&format!("{message}\n"));
    }
}

/// Print for somebody who starts `RustHost` without the console. The console
/// draws over it at once.
fn say(text: &str) {
    use std::io::Write as _;
    let mut output = std::io::stdout();
    // A closed standard output must not stop the server.
    let _ = output.write_all(crate::management::text::printable(text).as_bytes());
    let _ = output.flush();
}

fn is_same_file(left: &Path, right: &Path) -> bool {
    matches!((left.canonicalize(), right.canonicalize()), (Ok(left), Ok(right)) if left == right)
}

/// A database that is newer than an older version is the usual case.
fn explain_schema(kind: ChangeKind, mut error: CallError) -> CallError {
    if kind == ChangeKind::Downgrade && error.code == code::UNAVAILABLE {
        error.message = format!(
            "downgrade blocked because {}. RustHost never reverses a migration. Nothing changed",
            error.message
        );
    }
    error
}

/// What an operator grants, one sentence each.
fn grants(declaration: &Declaration) -> BTreeSet<String> {
    let required = |needed| if needed { "required" } else { "optional" };
    let capabilities = declaration
        .capabilities
        .iter()
        .map(|(capability, needed)| format!("{} ({})", capability.permission(), required(*needed)));
    let operations = declaration.plugins.iter().flat_map(|(id, plugin)| {
        let version = &plugin.version;
        let importance = required(plugin.required);
        let publisher = plugin
            .publisher
            .as_ref()
            .map_or_else(String::new, |key| format!(", publisher {}", show_key(key)));
        plugin.operations.iter().map(move |operation| {
            format!("Use {operation} of the plugin {id} {version} ({importance}{publisher})")
        })
    });
    let routes = declaration
        .cross_origin
        .iter()
        .map(|route| format!("Accept requests from other sites on the route {route}"));
    let handler = declaration
        .has_handler
        .then(|| "Run a WebAssembly component".to_owned());
    capabilities
        .chain(operations)
        .chain(routes)
        .chain(handler)
        .collect()
}

/// What visitors and the schedule can reach.
fn features(folder: &AppFolder) -> BTreeSet<String> {
    let manifest = &folder.manifest;
    let routes = manifest
        .routes
        .iter()
        .map(|route| format!("The route {} ({})", route.path, route.name));
    let tasks = manifest
        .tasks
        .iter()
        .map(|task| format!("The background task {}", task.name));
    routes.chain(tasks).collect()
}

fn shorten(paths: &[PathBuf]) -> Vec<String> {
    let mut names: Vec<String> = paths
        .iter()
        .take(MAX_LISTED)
        .map(|path| path.display().to_string())
        .collect();
    if let Some(more) = paths.len().checked_sub(MAX_LISTED).filter(|more| *more > 0) {
        names.push(format!("and {more} more"));
    }
    names
}
