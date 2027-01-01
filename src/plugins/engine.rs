//! All installed plugins, and starting and stopping them.

use std::{
    collections::BTreeMap,
    io,
    path::PathBuf,
    sync::{Arc, Mutex, PoisonError, RwLock, atomic::AtomicU32},
    time::Duration,
};

use futures::future::{BoxFuture, join_all};
use rusthost_package::{
    id::PackageId,
    manifest::{CallerKind, HostCapability, PluginDependency},
    plugin::PluginPackage,
};
use rusthost_plugin::protocol::{ServiceState, StreamAccess};
use tokio::{
    task::JoinSet,
    time::{Instant, sleep},
};

use tokio_util::sync::CancellationToken;

use super::{
    calls::{
        dispatch::{PluginHost, cancelled},
        grant::PluginGrant,
    },
    endpoint::{Endpoint, LocalStream, admit, is_authorized, is_passing},
    failure::{CallError, Result, code, failed, refuse},
    installation::{
        compatibility,
        generation::{self, Generation},
        install::{Phase, SpawnApproval, blocking},
        resolve::check_graph,
        sources::Sources,
        store::{Record, Store, remove_dir},
    },
    integrations::{backup, tor},
    jobs::{
        execution::Jobs,
        scheduler::{Scheduler, Slot},
    },
    plugin::{Activation, Configuration, Plugin, PluginState, lock},
    supervision::{
        monitor::Monitor,
        process::{Launch, Process},
        service,
    },
};
use crate::{
    host::config::{
        Config,
        package::{Effective, SettingsFile},
    },
    platform::{
        logging::PluginLog,
        storage::{files, layout},
    },
};

/// How long running calls may finish when their plugin is stopped, before they
/// are cancelled. Provisional.
const DRAIN: Duration = Duration::from_secs(10);
/// Provisional deadlines after the protocol greeting. A private ingress can
/// still be connecting to its network (typically one to two minutes for Tor).
const STARTUP: Duration = Duration::from_secs(10);
const INGRESS_STARTUP: Duration = Duration::from_mins(3);
/// How long a call may take to react to its cancellation. Provisional.
pub const CANCEL_GRACE: Duration = Duration::from_secs(5);
const STOP_GRACE: Duration = Duration::from_secs(5);
/// Waiting times after a failed accept, doubled each time. Provisional.
const FIRST_ACCEPT_DELAY: Duration = Duration::from_millis(1);
const MAX_ACCEPT_DELAY: Duration = Duration::from_secs(1);
/// A shortage can last, so it is logged at most this often.
const ACCEPT_LOG_INTERVAL: Duration = Duration::from_mins(1);

/// Serves one admitted private stream until it closes.
pub type StreamServer = Box<dyn FnOnce(LocalStream) -> BoxFuture<'static, ()> + Send>;
/// Admits one connection to the public site, or refuses it at its limit.
pub type SiteIngress = Arc<dyn Fn() -> Option<StreamServer> + Send + Sync>;

#[derive(Clone)]
pub struct Entry {
    pub record: Record,
    /// Or why the installed files cannot be used.
    pub plugin: Result<Arc<Plugin>>,
    /// A settings or startup failure does not change the verified package's
    /// declarations. Some optional dependencies have no saved grant.
    pub(super) inactive: Option<Inactive>,
}

#[derive(Clone)]
pub(super) enum Inactive {
    Needs(Arc<[PluginDependency]>),
    /// A failed restart may still have a verified settings schema. Keep it
    /// outside the live registry so calls cannot start the failed service.
    Settings(Arc<Plugin>),
}

impl Entry {
    pub(super) fn needs(&self) -> Option<&[PluginDependency]> {
        let plugin = match &self.inactive {
            Some(Inactive::Needs(needs)) => return Some(needs),
            Some(Inactive::Settings(plugin)) => plugin,
            None => self.plugin.as_ref().ok()?,
        };
        Some(&plugin.package.manifest.plugins)
    }

    pub(super) fn fail(&mut self, error: CallError) {
        if let Ok(plugin) = &self.plugin {
            self.inactive = Some(Inactive::Needs(
                plugin.package.manifest.plugins.clone().into(),
            ));
        }
        self.plugin = Err(error);
    }
}

/// Where plugins live and what they may use.
pub struct Environment {
    pub data_dir: PathBuf,
    pub settings_path: PathBuf,
    pub config: Arc<Config>,
    /// Without it, plugins get no `site-ingress` streams.
    pub ingress: Option<SiteIngress>,
    /// Whether persistent plugins run all the time, or only while something
    /// needs them.
    pub run_services: bool,
}

pub struct Engine {
    pub environment: Environment,
    pub store: Store,
    /// Trust may still be readable when only the native plugin store failed.
    pub sources: Result<Arc<Mutex<Sources>>>,
    available: Result<()>,
    pub scheduler: Arc<Scheduler>,
    pub jobs: Jobs,
    /// Calls between plugins open in the whole instance.
    pub nested_open: Arc<AtomicU32>,
    entries: RwLock<BTreeMap<PackageId, Entry>>,
    pub monitor: Monitor,
    pub(crate) history: crate::management::history::History,
}

impl Engine {
    /// Read what is installed and undo interrupted updates. Starts nothing.
    ///
    /// Blocking: it checks every installed file.
    pub fn open(mut environment: Environment) -> Result<Arc<Self>> {
        // Plugins run in a folder of their own, where a relative path leads
        // somewhere else.
        environment.data_dir = std::path::absolute(&environment.data_dir).map_err(failed(
            "The path of the data directory could not be resolved",
        ))?;
        let data_dir = &environment.data_dir;
        let config = &environment.config;
        let cache = layout::plugin_cache(data_dir);
        let sources = files::check_dirs(&cache, 2)
            .map_err(failed("The plugin cache is not a directory"))
            .and_then(|()| Sources::load(cache.clone()))
            .map(|sources| Arc::new(Mutex::new(sources)));
        let store = Store::new(layout::plugins(data_dir), config.packages.plugin_limits());
        let records = sources.as_ref().map_err(Clone::clone).and_then(|_| {
            generation::discard(&cache.join("run"))
                .map_err(failed("The last plugin run could not be cleared"))?;
            for folder in [layout::jobs(data_dir), cache.join("staging")] {
                remove_dir(&folder)
                    .map_err(failed("Temporary plugin files could not be deleted"))?;
            }
            store.records()
        });
        let engine = Arc::new(Self {
            available: records.as_ref().map(|_| ()).map_err(Clone::clone),
            sources,
            scheduler: Scheduler::new(&config.plugins),
            jobs: Jobs::default(),
            nested_open: Arc::new(AtomicU32::new(0)),
            entries: RwLock::default(),
            monitor: Monitor::default(),
            history: crate::management::history::History::default(),
            store,
            environment,
        });
        match records {
            Ok(records) => {
                for record in records {
                    engine.load(record);
                }
            }
            Err(error) => log::error!("Plugins are unavailable: {}", error.message),
        }
        Ok(engine)
    }

    /// Load the files of a record into a new, stopped activation. Blocking.
    pub fn load(&self, record: Record) -> Entry {
        let entry = self.read_entry(record);
        self.set_entry(entry.clone());
        entry
    }

    /// Read without publishing, so restart can still check service health.
    pub(super) fn read_entry(&self, record: Record) -> Entry {
        let saved = self.store.check_record(&record.id, Some(&record));
        let recovered = if let Err(error) = saved {
            Err(error)
        } else if record.installed {
            self.store.recover(&record).map(|recovered| {
                if recovered {
                    self.history.add(&format!(
                        "Recovered {} {} and its state after an interrupted plugin update",
                        record.id, record.version
                    ));
                }
            })
        } else {
            // An interrupted attempt to install an older version than the one
            // that was removed.
            if let Err(error) = self.store.recover_pending(&record.id, Some(&record)) {
                log::error!("Plugin {}: {}", record.id, error.message);
            }
            Err(not_installed(&record.id))
        };
        let entry = match recovered {
            Ok(()) => self.activate(record),
            Err(error) => Entry {
                record,
                plugin: Err(error),
                inactive: None,
            },
        };
        let record = &entry.record;
        if let Err(error) = &entry.plugin
            && record.installed
        {
            self.history.add(&format!(
                "Failed to load {} {}: {}",
                record.id, record.version, error.message
            ));
            log::error!("Plugin {} cannot be used: {}", record.id, error.message);
        }
        entry
    }

    /// Open the active package of a record.
    ///
    /// Blocking: it checks every file.
    fn checked_package(&self, record: &Record) -> Result<PluginPackage> {
        let id = &record.id;
        let package = self.store.open_package(id)?;
        if id.as_str() == backup::ID
            && (package.manifest.entry.is_component()
                || matches!(
                    package.manifest.entry.lifecycle(),
                    rusthost_package::manifest::Lifecycle::Persistent
                ))
        {
            return Err(refuse(
                code::INCOMPATIBLE,
                "Backup requires an on-demand worker",
            ));
        }
        compatibility::check(&package.manifest)?;
        if package.manifest.id != *id
            || package.manifest.version != record.version
            || package.digest() != record.digest
        {
            return Err(refuse(
                code::INCOMPATIBLE,
                "the package is not the one that was installed",
            ));
        }
        if package.manifest.entry.is_component() {
            let declared = &package.manifest.host;
            if declared
                .iter()
                .any(|need| need.required && !record.approved.host.contains(&need.capability))
                || record
                    .approved
                    .host
                    .iter()
                    .any(|cap| !declared.iter().any(|need| need.capability == *cap))
            {
                return Err(refuse(
                    code::NOT_APPROVED,
                    "component grants do not match the installed manifest",
                ));
            }
        }
        match &record.publisher {
            Some(key) => package
                .verify_signature(key)
                .map_err(|problem| refuse(super::failure::NOT_TRUSTED, problem.to_string()))?,
            None if package.is_signed()
                || record
                    .source
                    .as_ref()
                    .is_some_and(|source| !source.is_official()) =>
            {
                return Err(refuse(
                    super::failure::NOT_TRUSTED,
                    "the recorded publisher is missing",
                ));
            }
            None => {}
        }
        Ok(package)
    }

    pub(super) fn activate(&self, record: Record) -> Entry {
        let mut inactive = None;
        let plugin = self.checked_package(&record).and_then(|package| {
            let id = &record.id;
            let configure = || -> Result<_> {
                let settings = self.store.settings(id)?.unwrap_or_default();
                let secrets = self.store.secrets(id)?;
                self.store.prepare_folder(id)?;
                let generation = Generation::new(self.store.package_dir(id), &package)?;
                Ok((settings, secrets, generation))
            };
            let (settings, secrets, generation) = configure().inspect_err(|_| {
                inactive = Some(Inactive::Needs(package.manifest.plugins.clone().into()));
            })?;
            Ok(Plugin::new(Activation {
                configuration: Configuration::new(&package, &settings, &secrets),
                approved: record.approved.clone(),
                publisher: record.publisher.clone(),
                source: record.source.clone(),
                generation,
                state_dir: self.store.state_dir(id),
                log: Arc::new(PluginLog::open(&layout::plugin_log(
                    &self.environment.data_dir,
                    id.as_str(),
                ))),
                package,
            }))
        });
        Entry {
            record,
            plugin,
            inactive,
        }
    }

    pub fn entries(&self) -> BTreeMap<PackageId, Entry> {
        self.entries
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// Take only the selected enabled activations. No registry lock is
    /// held during process inspection, settings reads or service startup.
    pub(super) fn enabled(&self, select: impl Fn(&Record, &Plugin) -> bool) -> Vec<Arc<Plugin>> {
        self.entries
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .values()
            .filter(|entry| entry.record.enabled)
            .filter_map(|entry| {
                let plugin = entry.plugin.as_ref().ok()?;
                select(&entry.record, plugin).then(|| Arc::clone(plugin))
            })
            .collect()
    }

    pub fn entry(&self, id: &PackageId) -> Option<Entry> {
        self.entries
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .get(id)
            .cloned()
    }

    pub fn set_entry(&self, entry: Entry) {
        let watched = (entry.record.monitor && entry.record.enabled && entry.plugin.is_ok())
            .then(|| entry.record.id.clone());
        self.entries
            .write()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(entry.record.id.clone(), entry);
        if let Some(id) = watched {
            self.monitor.watch(id);
        }
    }

    pub fn forget(&self, id: &PackageId) {
        self.entries
            .write()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(id);
    }

    pub fn available(&self) -> Result<()> {
        self.available.clone()
    }

    pub fn sources(&self) -> Result<std::sync::MutexGuard<'_, Sources>> {
        Ok(lock(self.sources.as_ref().map_err(Clone::clone)?))
    }

    /// The entry of an installed plugin.
    pub fn installed(&self, id: &PackageId) -> Result<Entry> {
        self.available().map_err(|error| {
            refuse(
                code::UNAVAILABLE,
                format!("{id} is unavailable: {}", error.message),
            )
        })?;
        self.entry(id)
            .filter(|entry| entry.record.installed)
            .ok_or_else(|| not_installed(id))
    }

    /// A plugin that may be called now.
    pub fn usable(&self, id: &PackageId) -> Result<Arc<Plugin>> {
        let entry = self.installed(id)?;
        if !entry.record.enabled {
            return Err(refuse(code::DISABLED, format!("{id} is disabled")));
        }
        let plugin = entry.plugin?;
        self.check_ready(&plugin)?;
        Ok(plugin)
    }

    /// A call may have waited for a slot since the operator approved it.
    /// A replacement with the same ID must not inherit queued work.
    pub(super) fn check_current(&self, plugin: &Arc<Plugin>) -> Result<()> {
        let entries = self.entries.read().unwrap_or_else(PoisonError::into_inner);
        let current = entries.get(&plugin.id).is_some_and(|entry| {
            entry.record.installed
                && entry.record.enabled
                && entry
                    .plugin
                    .as_ref()
                    .is_ok_and(|active| Arc::ptr_eq(active, plugin))
        });
        drop(entries);
        if !current || plugin.retiring.is_cancelled() {
            return Err(refuse(
                code::UNAVAILABLE,
                format!("{} is stopping or has been replaced", plugin.id),
            ));
        }
        Ok(())
    }

    /// Keep exactly the validated activations, including indirect requirements.
    /// Requests then need only a health check, without reading settings or
    /// repeating the graph walk for every visitor.
    pub(crate) fn app_requirements(
        &self,
        roots: &[(&PackageId, &PluginGrant)],
    ) -> Result<Vec<Arc<Plugin>>> {
        if roots.is_empty() {
            return Ok(Vec::new());
        }
        self.available()?;
        let entries = self.entries();
        let mut dependencies = Vec::new();
        let installed = |id: &PackageId| {
            let entry = entries
                .get(id)
                .filter(|entry| entry.record.installed)
                .ok_or_else(|| not_installed(id))?;
            if !entry.record.enabled {
                return Err(refuse(code::DISABLED, format!("{id} is disabled")));
            }
            entry.plugin.as_ref().map_err(Clone::clone)
        };
        for &(id, grant) in roots {
            self.check_recipient(grant, installed(id)?, CallerKind::App)?;
        }
        check_graph(roots.iter().map(|(id, _)| *id), |id| {
            let plugin = installed(id)?;
            plugin.configured()?;
            dependencies.push(Arc::clone(plugin));
            self.required_children(plugin, &entries)
        })?;
        Ok(dependencies)
    }

    /// Check the settings and dependencies of the live activation.
    ///
    /// # Errors
    /// Names what the operator has to do.
    pub(super) fn check_ready(&self, plugin: &Plugin) -> Result<()> {
        plugin.configured()?;
        self.check_dependencies(plugin)
    }

    pub(super) fn check_dependencies(&self, plugin: &Plugin) -> Result<()> {
        if !plugin
            .package
            .manifest
            .plugins
            .iter()
            .any(|need| need.required)
        {
            return Ok(());
        }
        let entries = self.entries();
        check_graph([&plugin.id], |id| {
            let parent = if *id == plugin.id {
                plugin
            } else {
                let entry = entries.get(id).ok_or_else(|| not_installed(id))?;
                let found = entry.plugin.as_ref().map_err(Clone::clone)?;
                found.configured()?;
                found
            };
            self.required_children(parent, &entries)
        })
    }

    /// Settings as saved, or none if there is no file.
    pub fn settings(&self, plugin: &Plugin) -> Result<SettingsFile> {
        Ok(self.store.settings(&plugin.id)?.unwrap_or_default())
    }

    fn required_children<'a>(
        &self,
        plugin: &'a Plugin,
        entries: &BTreeMap<PackageId, Entry>,
    ) -> Result<Vec<&'a PackageId>> {
        let mut children = Vec::new();
        for need in plugin
            .package
            .manifest
            .plugins
            .iter()
            .filter(|need| need.required)
        {
            let found = entries.get(&need.id).filter(|entry| entry.record.installed);
            let problem = match found {
                None => "is not installed",
                Some(entry) if !entry.record.enabled => "is disabled",
                Some(entry) => match &entry.plugin {
                    Err(_) => "cannot be used",
                    Ok(found) if !need.version.matches(&found.package.manifest.version) => {
                        "has another version"
                    }
                    Ok(found) => {
                        self.check_dependency(plugin, need, found)?;
                        children.push(&need.id);
                        continue;
                    }
                },
            };
            return Err(CallError::retryable(
                code::UNAVAILABLE,
                format!(
                    "{} needs {} {}, which {problem}",
                    plugin.id, need.id, need.version
                ),
            ));
        }
        Ok(children)
    }

    /// State as shown to the operator, and why.
    pub fn state(&self, entry: &Entry) -> (PluginState, Option<String>) {
        if !entry.record.installed {
            return (PluginState::Removed, None);
        }
        let plugin = match &entry.plugin {
            Ok(plugin) => plugin,
            Err(error) => return (PluginState::Unusable, Some(error.message.clone())),
        };
        if plugin.retiring.is_cancelled() {
            return (
                PluginState::Stopping,
                Some("Temporarily unavailable while the plugin stops or is replaced".to_owned()),
            );
        }
        let ready = self.check_ready(plugin);
        if !entry.record.enabled {
            return (
                PluginState::Disabled,
                ready.err().map(|error| error.message),
            );
        }
        let health = plugin.health();
        match ready {
            Err(error) => (PluginState::Unusable, Some(error.message)),
            Ok(()) => (health.state, health.message),
        }
    }

    /// Start everything that is enabled.
    pub fn start_enabled(self: &Arc<Self>) {
        for plugin in self.enabled(|_, _| true) {
            self.start_one(&plugin);
        }
    }

    /// An installation, enablement or settings edit can satisfy an indirect
    /// dependency too. Retry services that never acquired a supervisor. A
    /// running supervisor owns its restart budget, even when exhausted.
    pub fn start(self: &Arc<Self>, plugin: &Arc<Plugin>) {
        self.start_one(plugin);
        if self.environment.run_services {
            let waiting = self.enabled(|record, other| {
                record.id != plugin.id
                    && other.is_persistent()
                    && other
                        .package
                        .manifest
                        .plugins
                        .iter()
                        .any(|need| need.required)
            });
            for other in waiting {
                self.start_service(&other);
            }
        }
    }

    fn start_one(self: &Arc<Self>, plugin: &Arc<Plugin>) {
        self.scheduler.open(&plugin.id, plugin.capacity());
        if plugin.is_persistent() && self.environment.run_services {
            self.start_service(plugin);
        }
    }

    /// Start the service of a persistent plugin unless it is running already.
    pub fn start_service(self: &Arc<Self>, plugin: &Arc<Plugin>) {
        if lock(&plugin.service).is_some() {
            return;
        }
        let ready = if plugin.current.borrow().is_some() {
            // This process already passed the activation check. Always
            // supervise it, including when a dependency just became unavailable.
            Ok(())
        } else {
            self.check_ready(plugin)
        };
        let mut service = lock(&plugin.service);
        if plugin.retiring.is_cancelled() {
            return;
        }
        match ready {
            Err(error) => log::warn!("Plugin {} was not started: {}", plugin.id, error.message),
            Ok(()) if service.is_none() => *service = Some(service::spawn(self, plugin)),
            Ok(()) => {}
        }
    }

    /// Stop an activation for good: refuse new calls, let running ones finish,
    /// cancel them, then stop every process.
    pub async fn stop(&self, plugin: &Plugin) {
        self.stop_within(plugin, Instant::now() + DRAIN + CANCEL_GRACE + STOP_GRACE)
            .await;
    }

    async fn stop_within(&self, plugin: &Plugin, deadline: Instant) {
        let remaining = || deadline.saturating_duration_since(Instant::now());
        plugin.retiring.cancel();
        self.monitor.forget(&plugin.id);
        self.scheduler.close(&plugin.id);
        if !plugin.is_persistent() || plugin.current.borrow().is_some() {
            plugin.set_state(PluginState::Stopping, None);
        }
        if !plugin.finished(remaining().min(DRAIN)).await {
            plugin.stopping.cancel();
            plugin.finished(remaining().min(CANCEL_GRACE)).await;
        }
        plugin.stopping.cancel();
        let service = lock(&plugin.service).take();
        if let Some(service) = service {
            service.stop.cancel();
            if service.task.await.is_err() {
                log::error!("The supervisor of plugin {} failed", plugin.id);
            }
        }
        // A cancelled async start can still have a blocking copy in flight.
        // Do not let the manager move the installation until it has left.
        let launches = plugin.launches.write().await;
        drop(launches);
        plugin.stop_processes(remaining().min(STOP_GRACE)).await;
        plugin.set_state(PluginState::Idle, None);
    }

    /// Stop everything within about `patience`.
    pub async fn shutdown(&self, patience: Duration) {
        self.jobs.cancel_all();
        let deadline = crate::host::runtime::shutdown::deadline(Instant::now(), patience);
        let entries = self.entries();
        let plugins = entries
            .values()
            .filter_map(|entry| entry.plugin.as_ref().ok());
        join_all(plugins.map(|plugin| self.stop_within(plugin, deadline))).await;
    }

    /// Start one process of a plugin and hand it its streams.
    pub async fn start_process(
        self: &Arc<Self>,
        plugin: &Arc<Plugin>,
        cancel: &CancellationToken,
        values: &Effective,
    ) -> Result<Arc<Process>> {
        self.check_current(plugin)?;
        self.check_ready(plugin)?;
        let record = self.installed(&plugin.id)?.record;
        let started = self
            .launch(plugin, cancel, values, Some(record), None)
            .await;
        // A required dependency stays unavailable until a launch succeeds.
        // Retry the greeting only, never the operation that failed.
        if !plugin.is_persistent() && !plugin.retiring.is_cancelled() {
            match &started {
                Ok(_) => plugin.set_state(PluginState::Idle, None),
                Err(error) if error.code != code::CANCELLED => {
                    plugin.record_failure(&error.message, 0);
                    plugin.set_state(PluginState::Unusable, Some(error.message.clone()));
                    if self.environment.run_services && plugin.id.as_str() != backup::ID {
                        service::retry_on_demand(self, plugin);
                    }
                }
                Err(_) => {}
            }
        }
        started
    }

    pub(super) async fn retry_worker(
        self: &Arc<Self>,
        plugin: &Arc<Plugin>,
        cancel: &CancellationToken,
    ) -> Result<()> {
        self.check_current(plugin)?;
        self.check_ready(plugin)?;
        let _permit = self.scheduler.immediate(&plugin.id, Slot::Request)?;
        let record = self.installed(&plugin.id)?.record;
        let values = plugin.values();
        let worker = self
            .launch(plugin, cancel, &values, Some(record), None)
            .await?;
        if let Some(stale) = plugin.keep_idle(worker, &values) {
            stale.stop(STOP_GRACE).await;
            return Err(refuse(
                code::UNAVAILABLE,
                "Settings changed during the retry",
            ));
        }
        Ok(())
    }

    /// An unpublished activation can negotiate its protocol and answer a
    /// ping, but cannot receive calls, call dependencies or serve ingress.
    pub(super) async fn probe(
        self: &Arc<Self>,
        plugin: &Arc<Plugin>,
        enabled: bool,
        reuse_worker: bool,
        phase: &Phase,
        before_spawn: Option<Arc<SpawnApproval>>,
    ) -> Result<Option<Arc<Process>>> {
        if plugin.is_component() {
            self.probe_component(plugin, before_spawn).await?;
            return Ok(None);
        }
        let live = enabled && self.environment.run_services && plugin.is_persistent();
        let values = if live {
            plugin.begin_service().await
        } else {
            plugin.values()
        };
        plugin.check_frames(&values)?;
        let process = self
            .launch(plugin, &plugin.retiring, &values, None, before_spawn)
            .await?;
        if enabled && (!plugin.is_persistent() || live) {
            let patience = if live && plugin.approved.host.contains(&HostCapability::SiteIngress) {
                INGRESS_STARTUP
            } else {
                STARTUP
            };
            let check = async {
                // Ready authenticates the greeting. A service still starting
                // must finish before the replacement can receive clients.
                if live {
                    sleep(Duration::from_millis(100)).await;
                }
                let mut shown = None;
                loop {
                    let report = plugin
                        .read_status(|status| (status.state, tor::progress(&plugin.id, status)));
                    match report {
                        Some((ServiceState::Failed, _)) => return false,
                        Some((ServiceState::Starting, step)) if !process.has_ended() => {
                            if step != shown
                                && let Some((label, percent)) = step
                            {
                                phase(label.to_owned(), percent.map(|n| f64::from(n) / 100.0));
                                shown = step;
                            }
                            sleep(Duration::from_millis(100)).await;
                        }
                        _ => {
                            if process.has_ended() || !process.ping(STOP_GRACE).await {
                                return false;
                            }
                            // Status and Pong share the same stream. A service can
                            // report failure or begin startup while answering us.
                            if plugin.startup_complete() {
                                return true;
                            }
                        }
                    }
                }
            };
            if !matches!(tokio::time::timeout(patience, check).await, Ok(true))
                || process.has_ended()
            {
                process.stop(STOP_GRACE).await;
                return Err(refuse(
                    code::UNAVAILABLE,
                    format!(
                        "{} failed its startup health check. Check the plugin log and settings",
                        plugin.id
                    ),
                ));
            }
        }
        if reuse_worker && !plugin.is_persistent() && plugin.id.as_str() != backup::ID {
            if let Some(unused) = plugin.keep_idle(process, &values) {
                unused.stop(STOP_GRACE).await;
            }
            Ok(None)
        } else if live {
            Ok(Some(process))
        } else {
            process.stop(STOP_GRACE).await;
            Ok(None)
        }
    }

    /// Publish only after the record and private state agree on the version.
    pub(super) fn publish(
        &self,
        record: Record,
        plugin: &Arc<Plugin>,
        service: Option<Arc<Process>>,
        has_swap: bool,
    ) -> Result<()> {
        // A service can report failure while the record's directory is
        // syncing. Serialize the live handoff with those reports too.
        let health = plugin.begin_publication(service.as_deref())?;
        if has_swap {
            self.store.commit_swap(&record)?;
        }
        if let Some(process) = service {
            plugin.set_service(Some(process));
        }
        self.set_entry(Entry {
            record,
            plugin: Ok(Arc::clone(plugin)),
            inactive: None,
        });
        drop(health);
        Ok(())
    }

    async fn launch(
        self: &Arc<Self>,
        plugin: &Arc<Plugin>,
        cancel: &CancellationToken,
        values: &Effective,
        expected: Option<Record>,
        before_spawn: Option<Arc<SpawnApproval>>,
    ) -> Result<Arc<Process>> {
        let probing = expected.is_none();
        let guard = tokio::select! {
            guard = Arc::clone(&plugin.launches).read_owned() => guard,
            () = cancel.cancelled() => return Err(cancelled()),
        };
        let check = || {
            if cancel.is_cancelled() {
                Err(cancelled())
            } else if plugin.retiring.is_cancelled() {
                Err(refuse(code::UNAVAILABLE, "the plugin is stopping"))
            } else {
                Ok(())
            }
        };
        check()?;
        let run = layout::plugin_cache(&self.environment.data_dir).join("run");
        let backup = if expected.is_some() && plugin.id.as_str() == backup::ID {
            Some(backup::context(&self.environment)?)
        } else {
            None
        };
        let owner = Arc::clone(plugin);
        let store = self.store.clone();
        let prepare = blocking(move || {
            if let Some(record) = &expected {
                store.check_record(&owner.id, Some(record))?;
            }
            let image = owner
                .generation
                .image(&run, &owner.package, store.limits())?;
            Ok((guard, image))
        });
        let (guard, image) = tokio::select! {
            result = prepare => result?,
            () = cancel.cancelled() => return Err(cancelled()),
        };
        check()?;
        files::check_dirs(&plugin.state_dir, 3)
            .map_err(failed("Invalid plugin state directory"))?;
        if !files::check_dir(&plugin.state_dir).map_err(failed("Invalid plugin state directory"))? {
            return Err(refuse(
                code::UNAVAILABLE,
                "the plugin state directory is missing",
            ));
        }
        let mut hello = plugin.hello(values);
        let wanted = plugin.approved.host.contains(&HostCapability::SiteIngress);
        let endpoint = match &self.environment.ingress {
            Some(ingress) if wanted => {
                let folder = layout::plugin_cache(&self.environment.data_dir).join("run");
                let endpoint = Endpoint::bind(&folder)
                    .map_err(failed("The private stream could not be opened"))?;
                hello.streams = Some(StreamAccess {
                    address: endpoint.address.clone(),
                    tokens: BTreeMap::from([(
                        HostCapability::SiteIngress.label().to_owned(),
                        endpoint.token.clone(),
                    )]),
                });
                Some((endpoint, Arc::clone(ingress)))
            }
            _ => None,
        };
        let process = Process::start(
            Launch {
                backup,
                executable: image.program()?,
                hello,
                log: Arc::clone(&plugin.log),
                host: Arc::new(PluginHost::new(self, plugin)),
            },
            cancel,
            before_spawn,
            || image.check_program(),
        )
        .await?;
        plugin.remember(&process);
        drop(guard);
        if let Some((endpoint, ingress)) = endpoint {
            let process = Arc::clone(&process);
            let mut service = plugin.current.subscribe();
            tokio::spawn(async move {
                if probing {
                    tokio::select! {
                        () = process.ended() => return,
                        ready = service.wait_for(Option::is_some) => if ready.is_err() { return },
                    }
                }
                let accept = || endpoint.accept();
                forward_streams(accept, &endpoint.token, ingress, &process).await;
            });
        }
        Ok(process)
    }
}

fn not_installed(id: &PackageId) -> CallError {
    refuse(code::NOT_INSTALLED, format!("{id} is not installed"))
}

/// Serve the private streams of a process until it ends.
///
/// Without them the plugin would look healthy and reach nobody. So a broken
/// endpoint ends the process, which its supervisor notices and replaces.
async fn forward_streams<F: Future<Output = io::Result<LocalStream>>>(
    accept: impl Fn() -> F,
    token: &str,
    ingress: SiteIngress,
    process: &Process,
) {
    if let Err(error) = serve_streams(accept, token, ingress, process.ended()).await {
        log::error!("A plugin's private stream endpoint failed: {error}");
        process
            .fail(format!("its private stream endpoint failed: {error}"))
            .await;
    }
}

/// Forward private streams to the public site until `ended`, which also closes
/// all of them.
///
/// # Errors
/// Fails if the endpoint cannot accept anything any more. Errors that may pass
/// are waited out, and streams that are open already go on meanwhile.
async fn serve_streams<F: Future<Output = io::Result<LocalStream>>>(
    accept: impl Fn() -> F,
    token: &str,
    ingress: SiteIngress,
    ended: impl Future<Output = ()>,
) -> io::Result<()> {
    let mut ended = std::pin::pin!(ended);
    let mut open = JoinSet::new();
    let mut delay = FIRST_ACCEPT_DELAY;
    let mut logged: Option<Instant> = None;
    loop {
        let mut stream = tokio::select! {
            () = &mut ended => return Ok(()),
            Some(_) = open.join_next() => continue,
            accepted = accept() => match accepted {
                Ok(stream) => stream,
                Err(error) if is_passing(&error) => {
                    if logged.is_none_or(|last| last.elapsed() >= ACCEPT_LOG_INTERVAL) {
                        log::warn!("A plugin's private streams cannot be accepted, retrying: {error}");
                        logged = Some(Instant::now());
                    }
                    tokio::select! {
                        () = &mut ended => return Ok(()),
                        () = sleep(delay) => {}
                    }
                    delay = delay.saturating_mul(2).min(MAX_ACCEPT_DELAY);
                    continue;
                }
                Err(error) => return Err(error),
            }
        };
        delay = FIRST_ACCEPT_DELAY;
        let (ingress, token) = (Arc::clone(&ingress), token.to_owned());
        open.spawn(async move {
            let kind = HostCapability::SiteIngress.label();
            if !is_authorized(&mut stream, kind, &token).await {
                log::warn!("A private stream was refused: wrong kind or token");
                return;
            }
            let Some(serve) = ingress() else {
                log::warn!("Connection limit reached; refusing a plugin's stream");
                return;
            };
            if admit(&mut stream).await.is_ok() {
                serve(stream).await;
            }
        });
    }
}

#[cfg(test)]
#[path = "../tests/unit/plugins/engine.rs"]
mod tests;
