//! Previewing, approving, resuming and cancelling an application, and its
//! settings. [`super::switch`] replaces what runs, and [`super::install`] adds
//! packages.

use std::{
    collections::{BTreeMap, BTreeSet},
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};

use rusthost_package::{
    Version,
    app::AppFolder,
    container::{
        ContainerLimits,
        sums::{SIGNATURE, SUMS},
    },
    id::PackageId,
    manifest::{PluginDependency, app::APP_MANIFEST},
    signature::PublisherKey,
};
use tokio::sync::watch;
use tokio_util::sync::CancellationToken;

use super::{
    install::{Prepared, Staged},
    site_folder::{self, Content},
    switch::DRAIN,
};
use crate::app::{
    App, Mode,
    data::{AppData, Owner},
    limits::AppLimit,
    record::{Approved, Declaration, Deployment, FromPackage, PluginGrant, Records, State},
    runtime::Program,
    views::{
        AppPlan, AppSummary, AppView, ChangeKind, MISSING_FOLDER, PlannedCapability, PlannedPlugin,
        PlannedRoute, PlannedTask, SetAside, SiteState,
    },
};
use crate::{
    host::config::package::{Effective, SettingChange, SettingView, SettingsFile, edit_secret},
    platform::storage::layout,
    plugins::{
        endpoint::random_name,
        engine::{Engine, Entry},
        failure::{
            CONFLICT, NOT_FOUND, Result, SETTINGS_INVALID, code, failed, invalid_package, refuse,
        },
        installation::{
            install::{Phase, blocking},
            sources::SourceId,
        },
        plugin::{Plugin, lock},
        views::{Dependent, plain_text, trust_label},
    },
    server::site::SiteSnapshot,
};

/// Decides what the listeners serve.
pub type Gate = Arc<watch::Sender<Mode>>;

/// The gate of a data directory, before anything of an application is read.
pub fn gate(data_dir: &Path) -> Gate {
    let mode = if Records::new(data_dir).is_static() {
        Mode::Static
    } else {
        Mode::Closed
    };
    Arc::new(watch::Sender::new(mode))
}

/// The installed plugin that a plan described. Another one needs a new preview.
#[derive(PartialEq, Eq)]
pub(super) struct SeenPlugin {
    version: Version,
    enabled: bool,
    /// A required dependency or setting may have been missing at preview.
    usable: bool,
    digest: String,
    publisher: Option<PublisherKey>,
    source: Option<SourceId>,
}

impl SeenPlugin {
    fn of(entry: &Entry, usable: bool) -> Self {
        Self {
            version: entry.record.version.clone(),
            enabled: entry.record.enabled,
            usable,
            digest: entry.record.digest.clone(),
            publisher: entry.record.publisher.clone(),
            source: entry.record.source.clone(),
        }
    }
}

/// What the operator was shown.
pub(super) struct Shown {
    pub(super) plan: AppPlan,
    declaration: Declaration,
    pub(super) owner: Option<Owner>,
    /// Everything that the application wants to use. `None` was not installed.
    pub(super) plugins: BTreeMap<PackageId, Option<SeenPlugin>>,
    /// `None` for the application that is unpacked in `site/`.
    pub(super) package: Option<Prepared>,
}

/// A checked application that only has to be switched on.
pub(super) struct Ready {
    pub(super) folder: AppFolder,
    pub(super) approved: Approved,
    pub(super) owner: Option<Owner>,
    pub(super) site: Arc<SiteSnapshot>,
    pub(super) values: Effective<AppLimit>,
    pub(super) program: Option<Program>,
    /// New code that takes the place of `site/`.
    pub(super) staged: Option<Staged>,
}

/// The checked storage used to read or edit settings.
pub(super) struct Configured {
    pub folder: AppFolder,
    pub data: AppData,
    pub publisher: Option<PublisherKey>,
    pub owner: Option<Owner>,
}

/// Everything around the one application of this instance.
pub struct Host {
    pub(super) engine: Arc<Engine>,
    pub(super) records: Records,
    pub(super) gate: Gate,
    pub(super) offer: Mutex<Option<super::updates::Offer>>,
    /// Keep transfers ordered without excluding local application changes.
    pub(super) transfers: tokio::sync::Mutex<()>,
    pub(super) shown: Mutex<Option<Shown>>,
    pub(super) problem: Mutex<Option<String>>,
    /// Held by everything that changes the state.
    pub(super) changes: tokio::sync::Mutex<()>,
    pub(super) drain_failed: AtomicBool,
    pub(super) is_stopping: AtomicBool,
}

impl Host {
    pub fn new(engine: Arc<Engine>, gate: Gate) -> Self {
        Self {
            records: Records::new(&engine.environment.data_dir),
            engine,
            gate,
            offer: Mutex::default(),
            transfers: tokio::sync::Mutex::default(),
            shown: Mutex::default(),
            problem: Mutex::default(),
            changes: tokio::sync::Mutex::default(),
            drain_failed: AtomicBool::new(false),
            is_stopping: AtomicBool::new(false),
        }
    }

    pub(super) fn data_dir(&self) -> &Path {
        &self.engine.environment.data_dir
    }

    pub(super) fn site_root(&self) -> PathBuf {
        layout::site_root(self.data_dir(), &self.engine.environment.config)
    }

    pub(super) fn data(&self, id: &PackageId) -> AppData {
        AppData::new(self.data_dir(), id)
    }

    pub(super) fn ownership(
        &self,
        id: &PackageId,
        publisher: Option<&PublisherKey>,
    ) -> Result<Option<Owner>> {
        if self
            .records
            .deletion()?
            .is_some_and(|deletion| deletion.id == *id)
        {
            return Err(refuse(
                CONFLICT,
                "deletion of this application’s data is pending",
            ));
        }
        self.data(id).check_owner(publisher)
    }

    fn active(&self) -> Option<Arc<App>> {
        match &*self.gate.borrow() {
            Mode::Active(app) => Some(Arc::clone(app)),
            Mode::Static | Mode::Closed => None,
        }
    }

    pub fn stopped_for_restore(&self) -> Result<tokio::sync::MutexGuard<'_, ()>> {
        let guard = self
            .changes
            .try_lock()
            .map_err(|_busy| refuse(CONFLICT, "An application change is in progress"))?;
        if self.engine.environment.run_services || self.active().is_some() {
            return Err(refuse(CONFLICT, "Stop RustHost first"));
        }
        Ok(guard)
    }

    /// Serialize with approvals, changes of settings, removals and reloads.
    /// Stop the selected application's writers for the entire archive job.
    pub async fn snapshot<T>(
        self: &Arc<Self>,
        target: &str,
        work: impl Future<Output = Result<T>>,
    ) -> Result<T> {
        let _changes = self
            .changes
            .try_lock()
            .map_err(|_busy| refuse(CONFLICT, "An application change is in progress"))?;
        let record = self.current_record()?;
        if self.is_stopping.load(Ordering::SeqCst)
            || (self.engine.environment.run_services && record.is_some() && self.active().is_none())
            || self.records.journal()?.is_some()
            || self.records.deletion()?.is_some()
        {
            return Err(refuse(
                CONFLICT,
                "The application is not ready for a snapshot",
            ));
        }
        let Some(app) = self
            .active()
            .filter(|app| target == "site" || app.approved.id.as_str() == target)
        else {
            return work.await;
        };
        self.gate.send_replace(Mode::Closed);
        if !app.stop(DRAIN).await {
            self.drain_failed.store(true, Ordering::SeqCst);
            let error = refuse(
                code::UNAVAILABLE,
                "Application work did not stop cleanly. Restart before backing up",
            );
            self.fail(&error, None);
            return Err(error);
        }
        drop(app);
        let answer = work.await;
        if !self.is_stopping.load(Ordering::SeqCst)
            && let Err(error) = self.start_approved().await
        {
            self.fail(&error, None);
            let outcome = answer
                .err()
                .map_or_else(|| "Backup created".to_owned(), |error| error.message);
            return Err(refuse(
                code::UNAVAILABLE,
                format!("{outcome}. Application restart failed: {}", error.message),
            ));
        }
        answer
    }

    /// Read and check the application in `site/`. Blocking.
    pub(super) fn inspect(&self, before: Option<&Approved>) -> Result<AppFolder> {
        let root = self.site_root();
        let Some((app, package)) = before.and_then(|app| Some((app, app.package.as_ref()?))) else {
            self.check_unpacked_files()?;
            let folder = AppFolder::open(&root, &self.limits()).map_err(invalid_package)?;
            let manifest = &folder.manifest;
            if let Some(app) = before
                && manifest.id == app.id
                && manifest.version.cmp_precedence(&app.version).is_lt()
            {
                return Err(refuse(
                    CONFLICT,
                    format!(
                        "version {} is older than the approved version ({}). Use Downgrade with an application package",
                        manifest.version, app.version
                    ),
                ));
            }
            return Ok(folder);
        };
        // An existing deployment pins its own digest and signer. Resuming
        // those bytes needs no new trust decision or working plugin store.
        let folder = self.reviewed(&root, package)?;
        if folder.manifest.id != app.id
            || folder.manifest.version != app.version
            || folder.manifest.update_source != package.update_source
        {
            return Err(refuse(
                CONFLICT,
                "the installed package identity differs from the approval",
            ));
        }
        Ok(folder)
    }

    pub(super) fn reviewed(&self, root: &Path, from: &FromPackage) -> Result<AppFolder> {
        AppFolder::open_reviewed(root, &self.limits(), &from.digest, from.publisher.as_ref())
            .map_err(invalid_package)
    }

    pub(super) fn limits(&self) -> ContainerLimits {
        self.engine.environment.config.packages.app_limits()
    }

    /// A partial restore cannot turn a running installation into a fresh
    /// review or make its data appear to be left over after removal.
    pub(super) fn current_record(&self) -> Result<Option<Deployment>> {
        let record = self.records.load()?;
        if let Some(active) = self.active()
            && record.as_ref().and_then(|saved| saved.app.as_ref()) != Some(&active.approved)
        {
            return Err(refuse(
                CONFLICT,
                "the running application does not match its deployment",
            ));
        }
        Ok(record)
    }

    /// The operator's record. Fails if the site is static.
    pub(super) fn deployment(&self) -> Result<Deployment> {
        self.current_record()?.ok_or_else(|| {
            refuse(
                NOT_FOUND,
                "this site serves static files. No application is active",
            )
        })
    }

    // Preview and approval

    /// Show what an application asks for: the package that waits in a site
    /// without one, or else the application that is unpacked in the site, which
    /// is closed for that.
    pub async fn preview(
        self: &Arc<Self>,
        phase: Phase,
        cancel: &CancellationToken,
    ) -> Result<AppPlan> {
        let _changes = self.changes.lock().await;
        let (host, cancel) = (Arc::clone(self), cancel.clone());
        blocking(move || {
            // Also before the site is closed.
            host.recover()?;
            if let Some(plan) = host.waiting_plan()? {
                return Ok(plan);
            }
            if host.records.is_static() && host.packages_in_site()?.is_some() {
                return host.prepare_dropped(&phase, &cancel);
            }
            host.make_plan()
        })
        .await
    }

    /// The names of the packages in a site that holds nothing else.
    pub(super) fn packages_in_site(&self) -> Result<Option<Vec<String>>> {
        let content = site_folder::content(&self.site_root())
            .map_err(failed("The site folder could not be read"))?;
        Ok(match content {
            Content::Packages(names) => Some(names),
            Content::Empty | Content::Other => None,
        })
    }

    fn make_plan(&self) -> Result<AppPlan> {
        if self.current_record()?.is_none() {
            // Only its name is looked at: a mistaken command must not close a
            // site that holds no application.
            if !has_manifest(&self.site_root()) {
                return Err(refuse(
                    NOT_FOUND,
                    format!("there is no {APP_MANIFEST} in the site folder"),
                ));
            }
            // From here on nothing of the folder is public any more.
            self.records.save(&Deployment {
                state: State::Requested,
                app: None,
            })?;
            self.gate.send_replace(Mode::Closed);
            log::info!("The site is closed until its application is approved or cancelled");
        }
        let before = self.deployment()?.app;
        let folder = self.inspect(before.as_ref())?;
        let before = before.filter(|app| app.id == folder.manifest.id);
        // The code of a package can be approved again where it is.
        let publisher = before.as_ref().and_then(Approved::publisher);
        let owner = self.ownership(&folder.manifest.id, publisher)?;
        let mut shown = self.describe(&folder, before.as_ref(), owner, None)?;
        shown.plan.installed = before.and_then(|app| app.package);
        let plan = shown.plan.clone();
        *lock(&self.shown) = Some(shown);
        Ok(plan)
    }

    /// An in-place review starts with the actual grants, even after edits to
    /// an unpacked manifest. A package change carries over prior refusals
    /// only for items the previous version requested.
    pub(super) fn describe(
        &self,
        folder: &AppFolder,
        before: Option<&Approved>,
        owner: Option<Owner>,
        change: Option<ChangeKind>,
    ) -> Result<Shown> {
        let manifest = &folder.manifest;
        let data = self.data(&manifest.id);
        data.recheck(owner.as_ref())?;
        let mut problems = Vec::new();
        let settings = data.settings()?.problems(folder, &data.secrets()?);
        problems.extend(
            settings
                .iter()
                .map(|problem| format!("setting {} {}", problem.key, problem.message)),
        );
        let mut seen = BTreeMap::new();
        let mut plugins = Vec::new();
        for need in &manifest.plugins {
            let installed = self.engine.installed(&need.id);
            let planned = PlannedPlugin {
                declined: before.is_some_and(|before| {
                    !before.plugins.contains_key(&need.id)
                        && (change.is_none() || before.declaration.plugins.contains_key(&need.id))
                }),
                ..self.planned_plugin(need, &installed)
            };
            let identity = installed
                .as_ref()
                .ok()
                .map(|entry| SeenPlugin::of(entry, planned.problem.is_none()));
            seen.insert(need.id.clone(), identity);
            plugins.push(planned);
        }
        self.engine.suggest_plugins(&manifest.plugins, &mut plugins);
        problems.extend(
            plugins
                .iter()
                .filter(|need| need.required)
                .filter_map(|need| {
                    let problem = need.problem.as_ref()?;
                    Some(if need.enabled {
                        format!("required plugin {}: {problem}", need.id)
                    } else {
                        format!("required plugin {problem}")
                    })
                }),
        );
        let plan = AppPlan {
            plan: random_name(8).map_err(failed("The preview could not be named"))?,
            id: manifest.id.clone(),
            name: plain_text(&manifest.name),
            has_handler: manifest.module.is_some(),
            version: manifest.version.clone(),
            description: manifest.description.as_deref().map(plain_text),
            license: manifest.license.as_deref().map(plain_text),
            homepage: manifest.homepage.clone(),
            capabilities: manifest
                .capabilities
                .iter()
                .map(|request| PlannedCapability {
                    capability: request.capability,
                    required: request.required,
                    reason: plain_text(&request.reason),
                    declined: before.is_some_and(|before| {
                        !before.capabilities.contains(&request.capability)
                            && (change.is_none()
                                || before
                                    .declaration
                                    .capabilities
                                    .contains_key(&request.capability))
                    }),
                })
                .collect(),
            plugins,
            routes: manifest
                .routes
                .iter()
                .map(|route| PlannedRoute {
                    name: route.name.clone(),
                    path: route.path.to_string(),
                    methods: route.methods.clone(),
                    cross_origin: route.cross_origin,
                })
                .collect(),
            tasks: manifest
                .tasks
                .iter()
                .map(|task| PlannedTask {
                    name: task.name.clone(),
                    every: task.every,
                })
                .collect(),
            schema: manifest.schema.unwrap_or(0),
            keeps_data: owner.is_some(),
            problems,
            installed: None,
            package: None,
        };
        Ok(Shown {
            plan,
            declaration: Declaration::of(manifest),
            owner,
            plugins: seen,
            package: None,
        })
    }

    fn grant(&self, need: &PluginDependency, installed: &Entry) -> Result<PluginGrant> {
        let publisher = need
            .publisher
            .as_ref()
            .or(installed.record.publisher.as_ref());
        let grant = PluginGrant::new(need, publisher.cloned(), installed.record.source.clone());
        self.engine.check_grant(&need.id, &grant)?;
        Ok(grant)
    }

    fn planned_plugin(&self, need: &PluginDependency, installed: &Result<Entry>) -> PlannedPlugin {
        let entry = installed.as_ref().ok();
        let problem = installed
            .as_ref()
            .map_err(Clone::clone)
            .and_then(|entry| self.grant(need, entry))
            .err();
        let operations = need.operations.iter().map(|wanted| {
            let known = entry.and_then(|entry| {
                let plugin = entry.plugin.as_ref().ok()?;
                let mut known = plugin.package.manifest.operations.iter();
                known.find(|operation| operation.id == *wanted)
            });
            let permission = known.map(|operation| plain_text(&operation.permission));
            (wanted.to_string(), permission)
        });
        PlannedPlugin {
            id: need.id.clone(),
            needs: need.version.to_string(),
            required: need.required,
            reason: plain_text(&need.reason),
            declined: false,
            operations: operations.collect(),
            trust: entry.and_then(|entry| {
                let publisher = entry.record.publisher.as_ref();
                let sources = self.engine.sources().ok()?;
                let mut label =
                    trust_label(&need.id, publisher, entry.record.source.as_ref(), &sources);
                drop(sources);
                if let Some(key) = publisher {
                    label.push_str(", ");
                    label.push_str(key.as_str());
                }
                Some(label)
            }),
            installed: entry.map(|entry| entry.record.version.clone()),
            enabled: entry.is_some_and(|entry| entry.record.enabled),
            publisher: need.publisher.clone(),
            source: entry.and_then(|entry| Some(entry.record.source.as_ref()?.name.clone())),
            size: entry.and_then(|entry| Some(entry.plugin.as_ref().ok()?.package.size())),
            offers: Vec::new(),
            problem: problem.map(|error| error.message),
        }
    }

    /// Approve what the preview `plan` showed, except the optional items named
    /// in `without`, and start the application. Returns the operator's files
    /// that were in the code from before.
    pub async fn approve(
        self: &Arc<Self>,
        plan: &str,
        without: BTreeSet<String>,
        phase: Phase,
        cancel: &CancellationToken,
    ) -> Result<Option<SetAside>> {
        let _changes = self.changes.lock().await;
        self.discard_old();
        let mut shown = lock(&self.shown)
            .take_if(|shown| shown.plan.plan == plan)
            .ok_or_else(|| {
                refuse(
                    CONFLICT,
                    "this review is out of date. Review the application again",
                )
            })?;
        if let Some(package) = shown.package.take() {
            return self
                .approve_package(shown, package, without, &phase, cancel)
                .await;
        }
        phase("Checking the application".to_owned(), None);
        let host = Arc::clone(self);
        let (folder, approved, owner) = blocking(move || {
            // The new record could make the last change look interrupted.
            host.recover()?;
            let before = host.deployment()?.app;
            if before.as_ref().and_then(|app| app.package.as_ref()) != shown.plan.installed.as_ref()
            {
                return Err(refuse(
                    CONFLICT,
                    "the installed application changed after the preview. Review it again",
                ));
            }
            let folder = host.inspect(before.as_ref())?;
            let mut approved = host.approval(&folder, &shown, &without)?;
            approved.package = shown.plan.installed;
            Ok((folder, approved, shown.owner))
        })
        .await?;
        // Whatever fails up to here leaves everything as it was.
        let ready = self.prepare(folder, approved, owner, None).await?;
        phase("Starting the application".to_owned(), None);
        self.switch(ready, phase).await
    }

    pub(super) fn approval(
        &self,
        folder: &AppFolder,
        shown: &Shown,
        without: &BTreeSet<String>,
    ) -> Result<Approved> {
        let manifest = &folder.manifest;
        let declaration = Declaration::of(manifest);
        if manifest.id != shown.plan.id
            || manifest.version != shown.plan.version
            || declaration != shown.declaration
        {
            return Err(refuse(
                CONFLICT,
                "the application was changed after the preview. Review it again",
            ));
        }
        self.data(&manifest.id).recheck(shown.owner.as_ref())?;
        // A plugin may have the same name as a capability. A qualified
        // choice affects just one. A bare refusal covers both optional parts.
        let mut optional = BTreeSet::new();
        let mut declined = |kind: &str, name: &str| {
            let qualified = format!("{kind}:{name}");
            let refused = without.contains(name) || without.contains(&qualified);
            optional.insert(qualified);
            optional.insert(name.to_owned());
            refused
        };
        let mut capabilities = BTreeSet::new();
        for request in &manifest.capabilities {
            if request.required || !declined("capability", request.capability.label()) {
                capabilities.insert(request.capability);
            }
        }
        let mut plugins = BTreeMap::new();
        for need in &manifest.plugins {
            if need.required || !declined("plugin", need.id.as_str()) {
                let installed = self.engine.installed(&need.id);
                let grant = installed
                    .as_ref()
                    .map_err(Clone::clone)
                    .and_then(|entry| self.grant(need, entry));
                let now = installed
                    .as_ref()
                    .ok()
                    .map(|entry| SeenPlugin::of(entry, grant.is_ok()));
                if shown.plugins.get(&need.id) != Some(&now) {
                    return Err(refuse(
                        CONFLICT,
                        format!(
                            "the plugin {} was changed after the preview. Review the application again",
                            need.id
                        ),
                    ));
                }
                match grant {
                    Ok(grant) => drop(plugins.insert(need.id.clone(), grant)),
                    Err(error) if need.required => return Err(error),
                    // The application works without it, and a later approval
                    // can add it.
                    Err(_) => {}
                }
            }
        }
        if let Some(name) = without.difference(&optional).next() {
            return Err(refuse(
                code::INVALID_ARGUMENTS,
                format!("{name} is not an optional part of this application"),
            ));
        }
        Ok(Approved {
            id: manifest.id.clone(),
            version: manifest.version.clone(),
            schema: 0,
            package: None,
            capabilities,
            plugins,
            declaration,
        })
    }

    // Starting

    /// Whether an approval still covers what is in the folder.
    pub(super) fn check_approval(
        &self,
        folder: &AppFolder,
        approved: &Approved,
    ) -> Result<Vec<Arc<Plugin>>> {
        let manifest = &folder.manifest;
        if manifest.id != approved.id {
            return Err(refuse(
                CONFLICT,
                format!(
                    "the site folder contains {}, but you approved {}",
                    manifest.id, approved.id
                ),
            ));
        }
        let ask_again = |what: &str| {
            refuse(
                code::NOT_APPROVED,
                format!("{what}; approve the application again"),
            )
        };
        if !approved.valid_grants() {
            return Err(ask_again(
                "the saved grants differ from the reviewed requests",
            ));
        }
        if approved.declaration != Declaration::of(manifest) {
            return Err(ask_again("the application asks for more than was approved"));
        }
        for request in manifest.capabilities.iter().filter(|item| item.required) {
            if !approved.capabilities.contains(&request.capability) {
                return Err(ask_again(&format!(
                    "{} is required now",
                    request.capability
                )));
            }
        }
        let mut roots = Vec::new();
        for need in manifest.plugins.iter().filter(|need| need.required) {
            let grant = approved
                .plugins
                .get(&need.id)
                .ok_or_else(|| ask_again(&format!("{} is required now", need.id)))?;
            roots.push((&need.id, grant));
        }
        self.engine.app_requirements(&roots)
    }

    pub(super) fn snapshot_site(&self, folder: &AppFolder) -> Result<Arc<SiteSnapshot>> {
        SiteSnapshot::of_app(
            &folder.public_root(),
            &folder.manifest.public,
            &self.engine.environment.config.site.favicon,
        )
        .map_err(failed("The public files cannot be used"))
    }

    /// Recheck the owner from the review before reading private data. A signed
    /// upgrade may still have the previous unsigned owner until commit.
    pub(super) async fn prepare(
        self: &Arc<Self>,
        folder: AppFolder,
        approved: Approved,
        owner: Option<Owner>,
        staged: Option<Staged>,
    ) -> Result<Ready> {
        let host = Arc::clone(self);
        blocking(move || {
            let mut approved = approved;
            if approved.package.is_none() {
                approved.restrict_to(&folder.manifest)?;
            }
            host.check_approval(&folder, &approved)?;
            let data = host.data(&approved.id);
            data.recheck(owner.as_ref())?;
            let values = data.values(&folder)?;
            let site = host.snapshot_site(&folder)?;
            let program = host.compile(&folder, Some(&values))?;
            // Before the running version is stopped.
            match host.check_database(&folder, &data) {
                // Unpacked code was changed where it is, so its old version
                // cannot go on: the activation finds this again and closes the
                // site.
                Err(error) if staged.is_none() && error.code == code::UNAVAILABLE => {}
                checked => approved.check_migrations(checked?)?,
            }
            Ok(Ready {
                folder,
                approved,
                owner,
                site,
                values,
                program,
                staged,
            })
        })
        .await
    }

    /// Compile the handler and check what it imports and exports. No code of it
    /// runs.
    pub(super) fn compile(
        &self,
        folder: &AppFolder,
        limits: Option<&Effective<AppLimit>>,
    ) -> Result<Option<Program>> {
        let cache = layout::app_runtime(self.data_dir()).join("cache");
        let has_tasks = !folder.manifest.tasks.is_empty();
        let module = folder.module.as_ref();
        module
            .map(|module| Program::compile(module, has_tasks, Some(&cache), limits))
            .transpose()
    }

    /// Start what was approved, or install a package that was dropped into an
    /// empty site. Called once, after the plugins were loaded.
    pub async fn resume(self: &Arc<Self>) {
        let _changes = self.changes.lock().await;
        if self.records.is_static() {
            self.clean_up().await;
            self.take_dropped().await;
            return;
        }
        if self.active().is_some() {
            return;
        }
        if let Err(error) = self.start_approved().await {
            self.fail(&error, None);
        }
        self.clean_up().await;
    }

    pub(super) async fn start_approved(self: &Arc<Self>) -> Result<()> {
        enum Found {
            /// An interrupted installation was undone, or a removal completed.
            Static,
            Requested,
            App(Box<(AppFolder, Approved, Option<Owner>)>),
        }
        let host = Arc::clone(self);
        let found = blocking(move || {
            let unfinished = host.settle()?;
            let Some(deployment) = host.records.load()? else {
                return unfinished.map_or(Ok(Found::Static), Err);
            };
            let Some(approved) = deployment.app else {
                return Ok(Found::Requested);
            };
            let folder = host.inspect(Some(&approved))?;
            let owner = host.ownership(&approved.id, approved.publisher())?;
            Ok(Found::App(Box::new((folder, approved, owner))))
        })
        .await?;
        let (folder, approved, owner) = match found {
            Found::Static => {
                self.gate.send_replace(Mode::Static);
                return Ok(());
            }
            Found::Requested => {
                log::warn!("The site is closed: its application waits for approval");
                return Ok(());
            }
            Found::App(found) => *found,
        };
        let ready = self.prepare(folder, approved, owner, None).await?;
        self.switch(ready, Arc::new(|_, _| {})).await.map(drop)
    }

    /// Look at the folder, the settings and the plugins again. Only changed
    /// public files do not interrupt the application.
    pub async fn reload(self: &Arc<Self>) -> Result<()> {
        let _changes = self.changes.lock().await;
        self.reload_locked().await
    }

    /// A plugin change only needs to rebind dependencies. Do not pick up
    /// unrelated edits to the site's code, public files or configuration.
    pub(crate) async fn refresh_dependencies(self: &Arc<Self>) -> Result<()> {
        let _changes = self.changes.lock().await;
        let Some(app) = self.active() else {
            return self.reload_locked().await;
        };
        if !app.manifest.plugins.iter().any(|need| need.required) {
            return Ok(());
        }
        match self.check_approval(&app.folder, &app.approved) {
            Ok(required) => {
                app.set_site(app.site(), required);
                Ok(())
            }
            Err(error) => {
                self.close(DRAIN).await;
                self.fail(&error, None);
                Err(error)
            }
        }
    }

    /// A later package in the batch can spend minutes starting. Reconnect
    /// retired handles as soon as the full required graph works again. Leave
    /// any failure or reload to the normal refresh at the end of the plan.
    pub(crate) async fn rebind_after_install(&self) {
        let _changes = self.changes.lock().await;
        if let Some(app) = self.active()
            && app.check_required().is_err()
            && let Ok(required) = self.check_approval(&app.folder, &app.approved)
        {
            app.set_site(app.site(), required);
        }
    }

    async fn reload_locked(self: &Arc<Self>) -> Result<()> {
        if !self.engine.environment.run_services
            || (self.active().is_none() && self.records.is_static())
        {
            return Ok(());
        }
        let host = Arc::clone(self);
        let is_same = blocking(move || host.refresh()).await;
        let result = match is_same {
            Ok(true) => Ok(()),
            Ok(false) => self.start_approved().await,
            Err(error) => Err(error),
        };
        if let Err(error) = &result {
            self.close(DRAIN).await;
            self.fail(error, None);
        }
        result
    }

    /// Publish new public files, and say whether that was all.
    fn refresh(&self) -> Result<bool> {
        // What stopped the cleanup of the last change may be gone.
        self.settle()?;
        let Some(app) = self.active() else {
            return Ok(false);
        };
        self.deployment()?;
        let folder = self.inspect(Some(&app.approved))?;
        if !folder.has_same_code(&app.folder) {
            return Ok(false);
        }
        let required = self.check_approval(&folder, &app.approved)?;
        self.ownership(&app.approved.id, app.approved.publisher())?;
        let values = self.data(&app.approved.id).values(&folder)?;
        if values != app.values {
            return Ok(false);
        }
        app.set_site(self.snapshot_site(&folder)?, required);
        // Tells the console about new numbers.
        self.gate.send_modify(|_| {});
        Ok(true)
    }

    /// Discard the package that waits, or return an unpacked application to
    /// static hosting. Everything in the folder then becomes public.
    ///
    /// # Errors
    /// Names the private parts, unless the operator confirmed them. Refuses an
    /// installed package, which only [`Self::remove`] takes away.
    pub async fn cancel(self: &Arc<Self>, publish_files: bool) -> Result<()> {
        let _changes = self.changes.lock().await;
        let host = Arc::clone(self);
        blocking(move || host.recover()).await?;
        if self.records.is_static() {
            let host = Arc::clone(self);
            return if blocking(move || {
                host.discard_old();
                host.discard(None)
            })
            .await?
            {
                Ok(())
            } else {
                Err(refuse(NOT_FOUND, "this site already serves static files"))
            };
        }
        self.check_unpacked()?;
        let private = private_parts(&self.site_root());
        if !private.is_empty() && !publish_files {
            return Err(refuse(
                CONFLICT,
                format!(
                    "visitors could download {} from the site folder. Move the application out \
                     first or confirm that you want to make these files public",
                    private.join(", ")
                ),
            ));
        }
        self.close_for_change().await?;
        let host = Arc::clone(self);
        blocking(move || host.records.clear()).await?;
        *lock(&self.shown) = None;
        *lock(&self.problem) = None;
        self.gate.send_replace(Mode::Static);
        log::info!("The site is static again");
        Ok(())
    }

    /// Refuse if the code in `site/` was installed from a package.
    fn check_unpacked(&self) -> Result<()> {
        let app = self.deployment()?.app;
        let Some(app) = app.filter(|app| app.package.is_some()) else {
            return self.check_unpacked_files();
        };
        Err(refuse(
            code::NOT_APPROVED,
            format!(
                "{0} was installed from a package. Its files stay private until it is removed, \
                 which needs the administrator password and keeps its data: \
                 rusthost-engine app remove {0}",
                app.id
            ),
        ))
    }

    /// These belong only to installed packages. An incomplete deployment
    /// record is not permission to adopt one as editable or publish it.
    fn check_unpacked_files(&self) -> Result<()> {
        for name in [SUMS, SIGNATURE] {
            match self.site_root().join(name).symlink_metadata() {
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                Err(error) => return Err(failed("The site folder could not be checked")(error)),
                Ok(_) => {
                    return Err(refuse(
                        CONFLICT,
                        "the site holds package metadata without its approval; restore the matching deployment record or move the package files away first",
                    ));
                }
            }
        }
        Ok(())
    }

    /// Maintenance cannot proceed after a timed-out drain, even on a later retry.
    pub(crate) async fn drain_for_maintenance(&self) -> bool {
        let _changes = self.changes.lock().await;
        self.is_stopping.store(true, Ordering::SeqCst);
        self.close(DRAIN).await
    }

    /// Stop the application within about `patience`. The record stays.
    pub async fn stop(&self, patience: Duration) {
        // An activation that is under way ends without starting anything.
        self.is_stopping.store(true, Ordering::SeqCst);
        self.close(patience).await;
        if tokio::time::timeout(patience, self.changes.lock())
            .await
            .is_err()
        {
            log::warn!("RustHost stops while an application is being activated");
        }
        self.close(patience).await;
    }

    // What an operator can ask

    /// Blocking.
    pub fn view(&self) -> AppView {
        self.discard_old();
        let root = self.site_root();
        let mut problem = lock(&self.problem).clone();
        if self.records.is_static() {
            let is_waiting = lock(&self.shown)
                .as_ref()
                .is_some_and(|shown| shown.package.is_some());
            let state = match site_folder::content(&root) {
                _ if is_waiting => SiteState::AwaitingApproval,
                Ok(Content::Empty | Content::Packages(_)) => SiteState::Empty,
                Ok(Content::Other) | Err(_) => SiteState::Static,
            };
            if !root.is_dir() {
                problem = Some(MISSING_FOLDER.to_owned());
            }
            return AppView {
                state,
                app: None,
                problem,
                manifest_in_site: has_manifest(&root).then(|| root.join(APP_MANIFEST)),
                packages_in_site: site_folder::packages(&root).unwrap_or_default(),
            };
        }
        let deployment = self.current_record().unwrap_or_else(|error| {
            problem.get_or_insert(error.message);
            None
        });
        let active = self.active();
        let state = match &deployment {
            _ if let Some(app) = &active
                && let Err(error) = app.check_required() =>
            {
                problem = Some(error.message);
                SiteState::Unavailable
            }
            Some(deployment) if deployment.state == State::Requested => SiteState::Requested,
            // Without a running instance, the record is all there is.
            Some(deployment)
                if active.is_some()
                    || (deployment.state == State::Active
                        && !self.engine.environment.run_services) =>
            {
                SiteState::Active
            }
            _ => SiteState::Unavailable,
        };
        AppView {
            state,
            app: deployment
                .and_then(|deployment| deployment.app)
                .map(|app| AppSummary {
                    plugin_checks: self.engine.app_plugin_checks(&app),
                    release: self.offer_for(&app).map(Box::new),
                    update_source: app
                        .package
                        .as_ref()
                        .and_then(|package| package.update_source.clone()),
                    has_handler: app.declaration.has_handler,
                    id: app.id,
                    version: app.version,
                    capabilities: app.capabilities.into_iter().collect(),
                    plugins: app.plugins.into_keys().collect(),
                    schema: app.schema,
                    jobs: active.map_or(0, |app| app.jobs.count()),
                    publisher: app
                        .package
                        .as_ref()
                        .and_then(|package| package.publisher.clone()),
                    package: app.package.map(|package| package.digest),
                }),
            problem: problem.filter(|_| state != SiteState::Active),
            manifest_in_site: None,
            packages_in_site: Vec::new(),
        }
    }

    /// Reserve only the dependencies of the matching review. Approval itself
    /// still checks the plan and every grant against the live installation.
    pub(crate) fn reviewed_plugins(
        &self,
        plan: &str,
        without: &BTreeSet<String>,
    ) -> Result<BTreeSet<PackageId>> {
        lock(&self.shown)
            .as_ref()
            .filter(|shown| shown.plan.plan == plan)
            .map(|shown| {
                shown
                    .plan
                    .plugins
                    .iter()
                    .filter(|need| {
                        need.required
                            || (!without.contains(need.id.as_str())
                                && !without.contains(&format!("plugin:{}", need.id)))
                    })
                    .map(|need| need.id.clone())
                    .collect()
            })
            .ok_or_else(|| {
                refuse(
                    CONFLICT,
                    "this review is out of date. Review the application again",
                )
            })
    }

    /// Read the application's approved grants for a plugin change. Blocking.
    pub(crate) fn approved_application(&self) -> Result<Option<Approved>> {
        Ok(self.current_record()?.and_then(|deployment| deployment.app))
    }

    /// Use the approved declaration even while a required plugin is down.
    /// A refused optional grant has no impact on the application.
    pub fn dependent_on(
        &self,
        id: &PackageId,
        affected: &BTreeMap<PackageId, Dependent>,
    ) -> Option<Dependent> {
        let active = self.active();
        let saved;
        let approved = if let Some(app) = &active {
            &app.approved
        } else {
            saved = self.approved_application().ok()??;
            &saved
        };
        Self::reviewed_dependency(approved, id, affected)
    }

    pub(crate) fn reviewed_dependency(
        approved: &Approved,
        id: &PackageId,
        affected: &BTreeMap<PackageId, Dependent>,
    ) -> Option<Dependent> {
        approved
            .plugins
            .iter()
            .filter_map(|(root, grant)| {
                let need = approved.declaration.plugins.get(root)?;
                let (via, required) = if root == id {
                    (None, need.required)
                } else {
                    let child = affected.get(root).filter(|child| child.enabled)?;
                    (Some(root.clone()), need.required && child.required)
                };
                Some(Dependent {
                    id: approved.id.clone(),
                    application: true,
                    via,
                    operations: grant.operations.clone(),
                    required,
                    enabled: true,
                })
            })
            .max_by_key(|item| (item.required, item.via.is_none()))
    }

    /// The application whose settings can be changed: also before its approval,
    /// which may need some of them.
    fn configured(&self) -> Result<Configured> {
        if let Some((_, waiting)) = self.waiting_package()? {
            waiting.data.recheck(waiting.owner.as_ref())?;
            return Ok(waiting);
        }
        let approved = self.deployment()?.app;
        let publisher = approved.as_ref().and_then(Approved::publisher).cloned();
        let folder = self.inspect(approved.as_ref())?;
        if let Some(approved) = approved
            && approved.id != folder.manifest.id
        {
            return Err(refuse(
                CONFLICT,
                "the application in the site folder differs from the one you approved",
            ));
        }
        let data = self.data(&folder.manifest.id);
        let owner = self.ownership(&folder.manifest.id, publisher.as_ref())?;
        Ok(Configured {
            folder,
            data,
            publisher,
            owner,
        })
    }

    fn claim_settings(&self, target: &Configured) -> Result<()> {
        let manifest = &target.folder.manifest;
        // A setting entered during review must not change the version
        // that last ran against retained data, even if review is abandoned.
        let version = target
            .owner
            .as_ref()
            .map_or(&manifest.version, |owner| &owner.version);
        let owner = target
            .data
            .claim(target.owner.as_ref(), version, target.publisher.as_ref())?;
        // Settings entered in this review are not previously retained data.
        if let Some(shown) = lock(&self.shown).as_mut()
            && shown.plan.id == manifest.id
            && shown.owner == target.owner
        {
            shown.owner = Some(owner);
        }
        Ok(())
    }

    /// Blocking.
    pub fn settings(&self) -> Result<Vec<SettingView>> {
        let Configured {
            folder,
            data,
            owner: _,
            publisher: _,
        } = self.configured()?;
        Ok(data.settings()?.views(&folder, &data.secrets()?))
    }

    /// Apply changes, all or none, and start again with them.
    pub async fn change_settings(
        self: &Arc<Self>,
        changes: Vec<SettingChange>,
        check_only: bool,
    ) -> Result<()> {
        let _changes = self.changes.lock().await;
        let host = Arc::clone(self);
        blocking(move || {
            let target = host.configured()?;
            let (folder, data) = (&target.folder, &target.data);
            // A damaged file can still be reset as a whole.
            let resets = matches!(changes.first(), Some(SettingChange::ResetAll));
            let mut settings = match data.settings() {
                Err(_) if resets => SettingsFile::default(),
                settings => settings?,
            };
            let file = settings
                .edit(folder, &changes, &data.secrets()?)
                .map_err(|problem| refuse(SETTINGS_INVALID, problem))?;
            if check_only {
                return Ok(());
            }
            host.claim_settings(&target)?;
            data.save_settings(&file)
        })
        .await?;
        if check_only {
            return Ok(());
        }
        self.apply_values().await
    }

    /// Set a secret, or clear it with `None`.
    pub async fn set_secret(self: &Arc<Self>, name: String, value: Option<String>) -> Result<()> {
        let _changes = self.changes.lock().await;
        let host = Arc::clone(self);
        blocking(move || {
            let target = host.configured()?;
            let (folder, data) = (&target.folder, &target.data);
            let file = edit_secret(
                folder,
                &data.settings()?,
                &mut data.secrets()?,
                &name,
                value,
            )
            .map_err(|problem| refuse(SETTINGS_INVALID, problem))?;
            host.claim_settings(&target)?;
            data.save_settings(&file)
        })
        .await?;
        self.apply_values().await
    }

    async fn apply_values(self: &Arc<Self>) -> Result<()> {
        // They are saved. What else is wrong is shown by the status.
        if let Err(error) = self.reload_locked().await {
            log::debug!("The application did not take the change: {}", error.message);
        }
        Ok(())
    }
}

/// Whether the folder has a manifest with exactly this name, also where the
/// filesystem ignores the case.
pub(super) fn has_manifest(root: &Path) -> bool {
    std::fs::read_dir(root).is_ok_and(|entries| {
        entries
            .flatten()
            .any(|entry| entry.file_name() == APP_MANIFEST)
    })
}

/// Parts of an application that are not meant for visitors.
fn private_parts(root: &Path) -> Vec<String> {
    ["app.toml", "handlers", "migrations", "assets", "schemas"]
        .into_iter()
        .filter(|name| std::fs::symlink_metadata(root.join(name)).is_ok())
        .map(ToOwned::to_owned)
        .collect()
}
