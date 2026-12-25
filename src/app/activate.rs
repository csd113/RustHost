//! Previewing, approving, starting, recovering and cancelling an application.
//!
//! Replacing `runtime/app/deployment.toml` is the commit point. Everything that
//! changes the database before it can be undone, also after a crash.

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
    Error as PackageError, Version,
    app::AppFolder,
    container::ContainerLimits,
    id::PackageId,
    manifest::{PluginDependency, app::APP_MANIFEST},
    signature::PublisherKey,
};
use tokio::sync::watch;

use super::{
    App, Mode, Parts, Started, budget,
    data::AppData,
    database::{self, Link, migrations, snapshot},
    limits::AppLimit,
    record::{Approved, Declaration, Deployment, Journal, PluginGrant, Records, State},
    runtime::Program,
    views::{
        AppPlan, AppSummary, AppView, PlannedCapability, PlannedPlugin, PlannedRoute, PlannedTask,
        SiteState,
    },
};
use crate::{
    config::package::{Effective, SettingChange, SettingView, SettingsFile, is_secret},
    plugins::{
        endpoint::random_name,
        engine::Engine,
        failure::{
            CONFLICT, CallError, NOT_FOUND, Result, SETTINGS_INVALID, code, failed,
            invalid_package, refuse,
        },
        install::blocking,
        plugin::lock,
        remove_dir,
        views::{Dependent, plain_text, trust_label},
    },
    site::SiteSnapshot,
    storage::{files, free_space, layout, private_dir::restrict_to_owner},
};

/// How long open requests may finish before a changed application replaces the
/// running one. Provisional.
const DRAIN: Duration = Duration::from_secs(5);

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

/// What the operator was shown.
struct Shown {
    plan: String,
    id: PackageId,
    version: Version,
    declaration: Declaration,
}

/// A checked application that only has to be switched on.
struct Ready {
    folder: AppFolder,
    approved: Approved,
    site: Arc<SiteSnapshot>,
    values: Effective<AppLimit>,
    program: Option<Program>,
}

/// Everything around the one application of this instance.
pub struct Host {
    engine: Arc<Engine>,
    records: Records,
    gate: Gate,
    shown: Mutex<Option<Shown>>,
    problem: Mutex<Option<String>>,
    /// Held by everything that changes the state.
    changes: tokio::sync::Mutex<()>,
    is_stopping: AtomicBool,
}

impl Host {
    pub fn new(engine: Arc<Engine>, gate: Gate) -> Self {
        Self {
            records: Records::new(&engine.environment.data_dir),
            engine,
            gate,
            shown: Mutex::default(),
            problem: Mutex::default(),
            changes: tokio::sync::Mutex::default(),
            is_stopping: AtomicBool::new(false),
        }
    }

    fn data_dir(&self) -> &Path {
        &self.engine.environment.data_dir
    }

    fn site_root(&self) -> PathBuf {
        layout::site_root(self.data_dir(), &self.engine.environment.config)
    }

    fn data(&self, id: &PackageId) -> AppData {
        AppData::new(self.data_dir(), id)
    }

    fn rollback(&self) -> PathBuf {
        layout::app_runtime(self.data_dir()).join("rollback")
    }

    fn active(&self) -> Option<Arc<App>> {
        match &*self.gate.borrow() {
            Mode::Active(app) => Some(Arc::clone(app)),
            Mode::Static | Mode::Closed => None,
        }
    }

    /// Read and check the application in `site/`. Blocking.
    fn inspect(&self) -> Result<AppFolder> {
        let limits = ContainerLimits {
            compressed: ContainerLimits::APP.compressed,
            ..self.engine.environment.config.packages.plugin_limits()
        };
        AppFolder::open(&self.site_root(), &limits).map_err(|error| match error {
            PackageError::Invalid(_) => invalid_package(error),
            PackageError::Io(error) => failed("The application could not be read")(error),
        })
    }

    /// The operator's record. Fails if the site is static.
    fn deployment(&self) -> Result<Deployment> {
        self.records.load()?.ok_or_else(|| {
            refuse(
                NOT_FOUND,
                "this site is static; no application is activated",
            )
        })
    }

    // Preview and approval

    /// Close the site and show what the application in it asks for.
    pub async fn preview(self: &Arc<Self>) -> Result<AppPlan> {
        let _changes = self.changes.lock().await;
        let host = Arc::clone(self);
        blocking(move || host.make_plan()).await
    }

    fn make_plan(&self) -> Result<AppPlan> {
        if self.records.is_static() {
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
        self.recover()?;
        let folder = self.inspect()?;
        let manifest = &folder.manifest;
        let data = self.data(&manifest.id);
        data.check_owner()?;
        let mut problems = Vec::new();
        let settings = data.settings()?.problems(&folder, &data.secrets()?);
        problems.extend(
            settings
                .iter()
                .map(|problem| format!("setting {} {}", problem.key, problem.message)),
        );
        let plugins: Vec<PlannedPlugin> = manifest
            .plugins
            .iter()
            .map(|need| self.planned_plugin(need))
            .collect();
        problems.extend(
            plugins
                .iter()
                .filter(|need| need.required)
                .filter_map(|need| {
                    let problem = need.problem.as_ref()?;
                    Some(format!("plugin {}: {problem}", need.id))
                }),
        );
        let plan = AppPlan {
            plan: random_name(8).map_err(failed("The preview could not be named"))?,
            id: manifest.id.clone(),
            name: plain_text(&manifest.name),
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
            keeps_data: data.exists(),
            problems,
        };
        *lock(&self.shown) = Some(Shown {
            plan: plan.plan.clone(),
            id: manifest.id.clone(),
            version: manifest.version.clone(),
            declaration: Declaration::of(manifest),
        });
        Ok(plan)
    }

    fn planned_plugin(&self, need: &PluginDependency) -> PlannedPlugin {
        let entry = self.engine.installed(&need.id).ok();
        let grant = self.grant(need);
        let problem = grant
            .and_then(|grant| self.engine.check_grant(&need.id, &grant))
            .err();
        let operations = need.operations.iter().map(|wanted| {
            let known = entry.as_ref().and_then(|entry| {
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
            operations: operations.collect(),
            trust: entry.as_ref().map(|entry| {
                let publisher = entry.record.publisher.as_ref();
                trust_label(&need.id, publisher, &lock(&self.engine.sources))
            }),
            installed: entry.map(|entry| entry.record.version),
            problem: problem.map(|error| error.message),
        }
    }

    /// The grant that an approval gives now: for the installed plugin and its
    /// publisher only.
    fn grant(&self, need: &PluginDependency) -> Result<PluginGrant> {
        let publisher = self.engine.installed(&need.id)?.record.publisher;
        if let Some(wanted) = &need.publisher
            && wanted.parse::<PublisherKey>().ok() != publisher
        {
            return Err(refuse(
                code::NOT_APPROVED,
                format!("the application needs {} from another publisher", need.id),
            ));
        }
        Ok(PluginGrant {
            version: need.version.clone(),
            operations: need.operations.iter().cloned().collect(),
            publisher,
        })
    }

    /// Approve what the preview `plan` showed, except the optional items named
    /// in `without`, and start the application.
    pub async fn approve(self: &Arc<Self>, plan: &str, without: &[String]) -> Result<()> {
        let _changes = self.changes.lock().await;
        let shown = lock(&self.shown)
            .take_if(|shown| shown.plan == plan)
            .ok_or_else(|| refuse(CONFLICT, "this preview is out of date; ask for a new one"))?;
        let without: BTreeSet<String> = without.iter().cloned().collect();
        let host = Arc::clone(self);
        let (folder, approved) = blocking(move || {
            let folder = host.inspect()?;
            let approved = host.approval(&folder, &shown, &without)?;
            Ok((folder, approved))
        })
        .await?;
        // Whatever fails up to here leaves everything as it was.
        let ready = self.prepare(folder, approved).await?;
        self.switch(ready).await
    }

    fn approval(
        &self,
        folder: &AppFolder,
        shown: &Shown,
        without: &BTreeSet<String>,
    ) -> Result<Approved> {
        let manifest = &folder.manifest;
        let declaration = Declaration::of(manifest);
        if manifest.id != shown.id
            || manifest.version != shown.version
            || declaration != shown.declaration
        {
            return Err(refuse(
                CONFLICT,
                "the application was changed after the preview; ask for a new one",
            ));
        }
        let mut optional = BTreeSet::new();
        let mut capabilities = BTreeSet::new();
        for request in &manifest.capabilities {
            let name = request.capability.to_string();
            if request.required || !without.contains(&name) {
                capabilities.insert(request.capability);
            }
            if !request.required {
                optional.insert(name);
            }
        }
        let mut plugins = BTreeMap::new();
        for need in &manifest.plugins {
            let name = need.id.to_string();
            if need.required || !without.contains(&name) {
                match self.grant(need) {
                    Ok(grant) => drop(plugins.insert(need.id.clone(), grant)),
                    Err(error) if need.required => return Err(error),
                    // The application works without it, and a later approval
                    // can add it.
                    Err(_) => {}
                }
            }
            if !need.required {
                optional.insert(name);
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
            capabilities,
            plugins,
            declaration,
        })
    }

    // Starting

    /// Whether an approval still covers what is in the folder.
    fn check_approval(&self, folder: &AppFolder, approved: &Approved) -> Result<()> {
        let manifest = &folder.manifest;
        if manifest.id != approved.id {
            return Err(refuse(
                CONFLICT,
                format!(
                    "the site folder now holds {}, and {} was approved",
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
        if !approved.declaration.covers(&Declaration::of(manifest)) {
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
        for need in manifest.plugins.iter().filter(|need| need.required) {
            let grant = approved
                .plugins
                .get(&need.id)
                .ok_or_else(|| ask_again(&format!("{} is required now", need.id)))?;
            self.engine.check_grant(&need.id, grant)?;
        }
        Ok(())
    }

    fn snapshot_site(&self, folder: &AppFolder) -> Result<Arc<SiteSnapshot>> {
        SiteSnapshot::of_app(
            &folder.public_root(),
            &folder.manifest.public,
            &self.engine.environment.config.site.favicon,
        )
        .map_err(failed("The public files cannot be used"))
    }

    /// Check everything that can be checked without changing anything.
    async fn prepare(self: &Arc<Self>, folder: AppFolder, approved: Approved) -> Result<Ready> {
        let host = Arc::clone(self);
        let ready = blocking(move || {
            host.check_approval(&folder, &approved)?;
            let values = host.data(&approved.id).values(&folder)?;
            let site = host.snapshot_site(&folder)?;
            let cache = layout::app_runtime(host.data_dir()).join("cache");
            let program = folder
                .module
                .as_ref()
                .map(|module| Program::compile(module, !folder.manifest.tasks.is_empty(), &cache))
                .transpose()?;
            Ok(Ready {
                folder,
                approved,
                site,
                values,
                program,
            })
        })
        .await?;
        if let Some(program) = &ready.program {
            program
                .try_out(budget(&ready.values))
                .await
                .map_err(|failure| {
                    refuse(
                        code::INCOMPATIBLE,
                        format!("the handler cannot be started: {failure}"),
                    )
                })?;
        }
        Ok(ready)
    }

    /// Replace whatever runs. A failure leaves the application unavailable.
    async fn switch(self: &Arc<Self>, ready: Ready) -> Result<()> {
        self.close(DRAIN).await;
        let host = Arc::clone(self);
        let approved = ready.approved.clone();
        let started = blocking(move || {
            let started = host.start(ready);
            started.inspect_err(|error| host.fail(error, Some(approved)))
        });
        let (app, waiting) = started.await?;
        if self.is_stopping.load(Ordering::SeqCst) {
            // The next start of RustHost starts it again.
            app.stop(Duration::ZERO).await;
            return Ok(());
        }
        *lock(&self.problem) = None;
        self.gate.send_replace(Mode::Active(Arc::clone(&app)));
        if self.engine.environment.run_services {
            app.run(waiting);
        }
        log::info!("The application is active");
        Ok(())
    }

    /// Refuse visitors and stop the application, if one runs.
    async fn close(&self, patience: Duration) {
        let before = self.gate.send_replace(Mode::Closed);
        if let Mode::Active(app) = before {
            app.stop(patience).await;
        }
    }

    /// Remember that it does not run. The next start tries again with what was
    /// `approved` now, or before.
    fn fail(&self, error: &CallError, approved: Option<Approved>) {
        log::error!("The application is unavailable: {}", error.message);
        *lock(&self.problem) = Some(error.message.clone());
        self.gate.send_replace(Mode::Closed);
        let save = || {
            let deployment = self.records.load();
            if let Some(journal) = self.records.journal()?
                && matches!(&deployment, Ok(Some(found)) if *found == journal.new)
            {
                // That activation succeeded. With another record, it would be
                // undone later, with everything stored since.
                self.records.clear_journal()?;
            }
            let app = match approved {
                Some(app) => Some(app),
                None => deployment?.and_then(|deployment| deployment.app),
            };
            let Some(app) = app else {
                return Ok(());
            };
            self.records.save(&Deployment {
                state: State::Unavailable,
                app: Some(app),
            })
        };
        let saved: Result<()> = save();
        if let Err(error) = saved {
            log::error!("{}", error.message);
        }
    }

    /// From a checked application to a running one. Blocking.
    fn start(&self, ready: Ready) -> Result<Started> {
        let Ready {
            folder,
            mut approved,
            site,
            values,
            program,
        } = ready;
        // An undo that failed left the only copy of the data in the rollback
        // folder, which the next steps would replace.
        self.recover()?;
        let data = self.data(&approved.id);
        data.claim(&approved.version)?;
        approved.schema = u32::try_from(folder.migrations.len()).unwrap_or(u32::MAX);
        let new = Deployment {
            state: State::Active,
            app: Some(approved.clone()),
        };
        let mut journal = None;
        let result = self
            .open_database(
                &folder,
                &data,
                &values,
                &new,
                program.is_some(),
                &mut journal,
            )
            .and_then(|link| {
                let parts = Parts {
                    approved,
                    folder,
                    site,
                    values,
                    plugins: Arc::clone(&self.engine),
                    handler: program.zip(link),
                };
                App::start(parts, &data.folder)
            })
            .and_then(|started| {
                // A damaged record is replaced as well.
                if !matches!(self.records.load(), Ok(Some(found)) if found == new) {
                    self.records.save(&new)?;
                }
                Ok(started)
            });
        match (&result, &journal) {
            (_, None) => {}
            (Ok(_), Some(_)) => self.finish(),
            (Err(_), Some(journal)) => self.undo(journal)?,
        }
        result
    }

    /// Open the database and apply what is new. `journal` is set as soon as
    /// something has to be undone after a failure.
    fn open_database(
        &self,
        folder: &AppFolder,
        data: &AppData,
        values: &Effective<AppLimit>,
        new: &Deployment,
        has_handler: bool,
        journal: &mut Option<Journal>,
    ) -> Result<Option<Link>> {
        if !has_handler {
            return Ok(None);
        }
        let open = || database::open_writer(&data.folder, values.limit(AppLimit::MaxDatabase));
        let unusable = |problem: String| refuse(code::UNAVAILABLE, problem);
        let had_database = database::file(&data.folder)
            .try_exists()
            .map_err(failed("The database could not be found"))?;
        if had_database {
            let link = open()?;
            let pending = migrations::pending(&link, &folder.migrations).map_err(unusable)?;
            if pending.is_empty() {
                return Ok(Some(link));
            }
            // Dropping the only connection closes the database cleanly.
            drop(link);
            self.check_space(&data.folder)?;
        }
        // Not active in between, so that a crash cannot look like success.
        self.records.save(&Deployment {
            state: State::Unavailable,
            app: new.app.clone(),
        })?;
        let rollback = self.rollback();
        remove_dir(&rollback)
            .and_then(|()| files::create_dir_all(&rollback))
            .and_then(|()| restrict_to_owner(&rollback))
            .map_err(failed("The rollback folder could not be prepared"))?;
        let entry = journal.insert(Journal {
            had_database,
            new: new.clone(),
        });
        self.records.save_journal(entry)?;
        if had_database {
            snapshot::take(&data.folder, &rollback).map_err(failed(
                "The database could not be copied before its migration",
            ))?;
        }
        let link = open()?;
        let pending = migrations::pending(&link, &folder.migrations).map_err(unusable)?;
        migrations::apply(&link, pending).map_err(unusable)?;
        Ok(Some(link))
    }

    /// Whether the copy of the database for the rollback has room. It can still
    /// fail if the disk is not known, or fills up meanwhile.
    fn check_space(&self, folder: &Path) -> Result<()> {
        const MIB: u64 = 1024 * 1024;
        let needed = std::fs::metadata(database::file(folder))
            .map_err(failed("The database could not be read"))?
            .len();
        let rollback = self.rollback();
        match rollback.parent().and_then(free_space::available) {
            Some(free) if free < needed => Err(refuse(
                code::LIMIT_EXCEEDED,
                format!(
                    "a migration first copies the database, which needs {} MiB, but the disk has \
                     only {} MiB free; the database was not changed",
                    needed.div_ceil(MIB),
                    free / MIB
                ),
            )),
            _ => Ok(()),
        }
    }

    /// The activation is recorded, so what could undo it can go.
    fn finish(&self) {
        let done = self.records.clear_journal().and_then(|()| {
            remove_dir(&self.rollback()).map_err(failed("The rollback copy could not be deleted"))
        });
        if let Err(error) = done {
            log::warn!("{}", error.message);
        }
    }

    /// Bring back the database from before an activation.
    fn undo(&self, journal: &Journal) -> Result<()> {
        if let Some(app) = &journal.new.app {
            let folder = self.data(&app.id).folder;
            snapshot::restore(&folder, &self.rollback(), journal.had_database)
                .map_err(failed("The database from before could not be restored"))?;
        }
        self.records.clear_journal()?;
        remove_dir(&self.rollback()).map_err(failed("The rollback copy could not be deleted"))
    }

    /// Complete or undo what a crash interrupted.
    fn recover(&self) -> Result<()> {
        let Some(journal) = self.records.journal()? else {
            return Ok(());
        };
        if self.records.load()?.as_ref() == Some(&journal.new) {
            self.finish();
            return Ok(());
        }
        log::warn!("An interrupted activation is undone");
        self.undo(&journal)
    }

    /// Start what was approved. Called once, after the plugins were loaded.
    pub async fn resume(self: &Arc<Self>) {
        let _changes = self.changes.lock().await;
        if self.records.is_static() || self.active().is_some() {
            return;
        }
        if let Err(error) = self.start_approved().await {
            self.fail(&error, None);
        }
    }

    async fn start_approved(self: &Arc<Self>) -> Result<()> {
        let host = Arc::clone(self);
        let found = blocking(move || {
            host.recover()?;
            // A journal alone can remain if the site became static.
            let Some(deployment) = host.records.load()? else {
                return Err(refuse(
                    code::UNAVAILABLE,
                    "the record of the application is missing",
                ));
            };
            let Some(approved) = deployment.app else {
                return Ok(None);
            };
            host.inspect().map(|folder| Some((folder, approved)))
        })
        .await?;
        let Some((folder, approved)) = found else {
            log::warn!("The site is closed: its application waits for approval");
            return Ok(());
        };
        let ready = self.prepare(folder, approved).await?;
        self.switch(ready).await
    }

    /// Look at the folder, the settings and the plugins again. Only changed
    /// public files do not interrupt the application.
    pub async fn reload(self: &Arc<Self>) -> Result<()> {
        let _changes = self.changes.lock().await;
        self.reload_locked().await
    }

    async fn reload_locked(self: &Arc<Self>) -> Result<()> {
        if self.records.is_static() || !self.engine.environment.run_services {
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
        let Some(app) = self.active() else {
            return Ok(false);
        };
        let folder = self.inspect()?;
        self.check_approval(&folder, &app.approved)?;
        let values = self.data(&app.approved.id).values(&folder)?;
        if !folder.has_same_code(&app.folder) || values != app.values {
            return Ok(false);
        }
        app.set_site(self.snapshot_site(&folder)?);
        // Tells the console about new numbers.
        self.gate.send_modify(|_| {});
        Ok(true)
    }

    /// Return to static hosting. Everything in the folder becomes public.
    ///
    /// # Errors
    /// Names the private parts, unless the operator confirmed them.
    pub async fn cancel(self: &Arc<Self>, publish_files: bool) -> Result<()> {
        let _changes = self.changes.lock().await;
        if self.records.is_static() {
            return Err(refuse(NOT_FOUND, "this site is static already"));
        }
        let private = private_parts(&self.site_root());
        if !private.is_empty() && !publish_files {
            return Err(refuse(
                CONFLICT,
                format!(
                    "visitors could then download {} from the site folder; move the application \
                     away first, or confirm that these files become public",
                    private.join(", ")
                ),
            ));
        }
        self.close(DRAIN).await;
        let host = Arc::clone(self);
        blocking(move || {
            host.recover()?;
            host.records.clear()
        })
        .await?;
        *lock(&self.shown) = None;
        *lock(&self.problem) = None;
        self.gate.send_replace(Mode::Static);
        log::info!("The site is static again");
        Ok(())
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
        let root = self.site_root();
        if self.records.is_static() {
            return AppView {
                state: SiteState::Static,
                app: None,
                problem: (!root.is_dir()).then(|| "the site folder is missing".to_owned()),
                manifest_in_site: has_manifest(&root).then(|| root.join(APP_MANIFEST)),
            };
        }
        let mut problem = lock(&self.problem).clone();
        let deployment = self.records.load().unwrap_or_else(|error| {
            problem.get_or_insert(error.message);
            None
        });
        let active = self.active();
        let state = match &deployment {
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
                    id: app.id,
                    version: app.version,
                    capabilities: app.capabilities.into_iter().collect(),
                    plugins: app.plugins.into_keys().collect(),
                    schema: app.schema,
                    jobs: active.map_or(0, |app| app.jobs.count()),
                }),
            problem: problem.filter(|_| state != SiteState::Active),
            manifest_in_site: None,
        }
    }

    /// The application as a user of a plugin.
    pub fn dependent_on(&self, id: &PackageId) -> Option<Dependent> {
        let approved = self.records.load().ok()??.app?;
        approved.plugins.get(id)?;
        let active = self.active();
        let required = active.as_ref().is_none_or(|app| {
            let mut needs = app.manifest.plugins.iter();
            needs.any(|need| need.id == *id && need.required)
        });
        Some(Dependent {
            id: approved.id,
            required,
            enabled: true,
        })
    }

    /// The application whose settings can be changed: also before its approval,
    /// which may need some of them.
    fn configured(&self) -> Result<(AppFolder, AppData)> {
        let approved = self.deployment()?.app;
        let folder = self.inspect()?;
        if let Some(approved) = approved
            && approved.id != folder.manifest.id
        {
            return Err(refuse(
                CONFLICT,
                "the site folder holds another application than the approved one",
            ));
        }
        let data = self.data(&folder.manifest.id);
        data.check_owner()?;
        Ok((folder, data))
    }

    /// Blocking.
    pub fn settings(&self) -> Result<Vec<SettingView>> {
        let (folder, data) = self.configured()?;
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
            let (folder, data) = host.configured()?;
            // A damaged file can still be reset as a whole.
            let resets = matches!(changes.first(), Some(SettingChange::ResetAll));
            let mut settings = match data.settings() {
                Err(_) if resets => SettingsFile::default(),
                settings => settings?,
            };
            for change in &changes {
                settings
                    .apply(&folder, change)
                    .map_err(|problem| refuse(SETTINGS_INVALID, problem))?;
            }
            // A value that is still missing may be set with the next change.
            let problems: Vec<String> = settings
                .problems(&folder, &data.secrets()?)
                .into_iter()
                .filter(|problem| !problem.missing)
                .map(|problem| format!("{} {}", problem.key, problem.message))
                .collect();
            if !problems.is_empty() {
                return Err(refuse(SETTINGS_INVALID, problems.join("; ")));
            }
            if check_only {
                return Ok(());
            }
            data.claim(&folder.manifest.version)?;
            data.save_settings(&folder, &settings)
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
            let (folder, data) = host.configured()?;
            if !is_secret(&folder, &name) {
                return Err(refuse(
                    SETTINGS_INVALID,
                    format!("'{name}' is not a secret of this application"),
                ));
            }
            let mut secrets = data.secrets()?;
            match value {
                Some(value) if value.is_empty() => {
                    return Err(refuse(SETTINGS_INVALID, "a secret cannot be empty"));
                }
                Some(value) => drop(secrets.insert(name, value)),
                None => drop(secrets.remove(&name)),
            }
            data.claim(&folder.manifest.version)?;
            data.save_secrets(&secrets)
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
fn has_manifest(root: &Path) -> bool {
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
