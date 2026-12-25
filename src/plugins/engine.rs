//! All installed plugins, and starting and stopping them.

use std::{
    collections::BTreeMap,
    io,
    path::PathBuf,
    sync::{Arc, Mutex, PoisonError, RwLock, atomic::AtomicU32},
    time::Duration,
};

use futures::future::{BoxFuture, join_all};
use rusthost_package::{id::PackageId, manifest::HostCapability};
use rusthost_plugin::protocol::StreamAccess;
use tokio::{
    task::JoinSet,
    time::{Instant, sleep},
};

use super::{
    calls::PluginHost,
    endpoint::{Endpoint, LocalStream, admit, is_authorized, is_passing},
    failure::{CallError, Result, code, failed, refuse},
    jobs::Jobs,
    monitor::Monitor,
    plugin::{Activation, Plugin, PluginState, lock},
    process::{Launch, Process},
    resolve::{describe_cycle, find_cycle},
    scheduler::Scheduler,
    service,
    sources::Sources,
    store::{Record, Store, remove_dir},
};
use crate::{
    config::{Config, package::SettingsFile},
    logging::PluginLog,
    storage::layout,
};

/// How long running calls may finish when their plugin is stopped, before they
/// are cancelled. Provisional.
const DRAIN: Duration = Duration::from_secs(10);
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
}

/// Where plugins live and what they may use.
pub struct Environment {
    pub data_dir: PathBuf,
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
    pub sources: Mutex<Sources>,
    pub scheduler: Arc<Scheduler>,
    pub jobs: Jobs,
    /// Calls between plugins open in the whole instance.
    pub nested_open: Arc<AtomicU32>,
    entries: RwLock<BTreeMap<PackageId, Entry>>,
    pub monitor: Monitor,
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
        // Leftovers of a crash. Nothing in these folders is worth keeping.
        for folder in [
            layout::jobs(data_dir),
            cache.join("staging"),
            cache.join("run"),
        ] {
            remove_dir(&folder).map_err(failed("Temporary plugin files could not be deleted"))?;
        }
        let store = Store::open(layout::plugins(data_dir), config.packages.plugin_limits())
            .map_err(failed("The plugins folder could not be prepared"))?;
        let engine = Arc::new(Self {
            sources: Mutex::new(Sources::load(cache)?),
            scheduler: Scheduler::new(&config.plugins),
            jobs: Jobs::default(),
            nested_open: Arc::new(AtomicU32::new(0)),
            entries: RwLock::default(),
            monitor: Monitor::default(),
            store,
            environment,
        });
        for record in engine.store.records()? {
            engine.load(record);
        }
        Ok(engine)
    }

    /// Load the files of a record into a new, stopped activation. Blocking.
    pub fn load(&self, record: Record) -> Entry {
        let plugin = if record.installed {
            self.store
                .recover(&record)
                .and_then(|()| self.activate(&record))
        } else {
            // An interrupted attempt to install an older version than the one
            // that was removed.
            if let Err(error) = self.store.restore_state(&record.id) {
                log::error!("Plugin {}: {}", record.id, error.message);
            }
            Err(not_installed(&record.id))
        };
        if let Err(error) = &plugin
            && record.installed
        {
            log::error!("Plugin {} cannot be used: {}", record.id, error.message);
        }
        let entry = Entry { record, plugin };
        self.set_entry(entry.clone());
        entry
    }

    /// Open the active package of a record.
    ///
    /// Blocking: it checks every file.
    pub fn activate(&self, record: &Record) -> Result<Arc<Plugin>> {
        let id = &record.id;
        let package = self.store.open_package(id)?;
        if package.manifest.id != *id || package.digest() != record.digest {
            return Err(refuse(
                code::INCOMPATIBLE,
                "the package is not the one that was installed",
            ));
        }
        let settings = self.store.settings(id)?.unwrap_or_default();
        let secrets = self.store.secrets(id)?;
        self.store.prepare_folder(id)?;
        Ok(Plugin::new(Activation {
            values: settings.effective(&package, &secrets),
            approved: record.approved.clone(),
            package_dir: self.store.package_dir(id),
            state_dir: self.store.state_dir(id),
            log: Arc::new(PluginLog::open(&layout::plugin_log(
                &self.environment.data_dir,
                id.as_str(),
            ))),
            package,
        }))
    }

    pub fn entries(&self) -> BTreeMap<PackageId, Entry> {
        self.entries
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    pub fn entry(&self, id: &PackageId) -> Option<Entry> {
        self.entries
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .get(id)
            .cloned()
    }

    pub fn set_entry(&self, entry: Entry) {
        self.entries
            .write()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(entry.record.id.clone(), entry);
    }

    pub fn forget(&self, id: &PackageId) {
        self.entries
            .write()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(id);
    }

    /// The entry of an installed plugin.
    pub fn installed(&self, id: &PackageId) -> Result<Entry> {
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

    /// Whether settings and required dependencies let this plugin run.
    ///
    /// # Errors
    /// Names what the operator has to do.
    pub fn check_ready(&self, plugin: &Plugin) -> Result<()> {
        let settings = self.settings(plugin)?;
        let problems = settings.problems(&plugin.package, &self.store.secrets(&plugin.id)?);
        if !problems.is_empty() {
            let problems: Vec<String> = problems
                .iter()
                .map(|problem| format!("{} {}", problem.key, problem.message))
                .collect();
            return Err(refuse(
                super::failure::SETTINGS_INVALID,
                format!("settings of {}: {}", plugin.id, problems.join("; ")),
            ));
        }
        self.check_dependencies(plugin)
    }

    /// Settings as saved, or none if there is no file.
    pub fn settings(&self, plugin: &Plugin) -> Result<SettingsFile> {
        Ok(self.store.settings(&plugin.id)?.unwrap_or_default())
    }

    fn check_dependencies(&self, plugin: &Plugin) -> Result<()> {
        let entries = self.entries();
        let graph: BTreeMap<PackageId, Vec<PackageId>> = entries
            .values()
            .filter_map(|entry| {
                let plugin = entry.plugin.as_ref().ok()?;
                let needs = plugin.package.manifest.plugins.iter();
                Some((
                    plugin.id.clone(),
                    needs.map(|need| need.id.clone()).collect(),
                ))
            })
            .collect();
        if let Some(cycle) = find_cycle(&graph).filter(|cycle| cycle.contains(&plugin.id)) {
            return Err(refuse(super::failure::DEPENDENCY, describe_cycle(&cycle)));
        }
        // Without a cycle this ends.
        let mut waiting = vec![plugin];
        while let Some(plugin) = waiting.pop() {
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
                            waiting.push(found);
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
        }
        Ok(())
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
        for entry in self.entries().values() {
            if entry.record.enabled
                && let Ok(plugin) = &entry.plugin
            {
                self.start(plugin);
            }
        }
    }

    /// Accept calls, and run the service of a persistent plugin.
    pub fn start(self: &Arc<Self>, plugin: &Arc<Plugin>) {
        self.scheduler.open(&plugin.id, plugin.capacity());
        if plugin.is_persistent() && self.environment.run_services {
            self.start_service(plugin);
        }
    }

    /// Start the service of a persistent plugin unless it is running already.
    pub fn start_service(self: &Arc<Self>, plugin: &Arc<Plugin>) {
        let ready = self.check_ready(plugin);
        let mut service = lock(&plugin.service);
        match ready {
            Err(error) => log::warn!("Plugin {} was not started: {}", plugin.id, error.message),
            Ok(()) if service.is_none() => *service = Some(service::spawn(self, plugin)),
            Ok(()) => {}
        }
    }

    /// Start persistent plugins that were waiting for `id`.
    pub fn start_waiting(self: &Arc<Self>, id: &PackageId) {
        for entry in self.entries().values() {
            if entry.record.enabled
                && let Ok(plugin) = &entry.plugin
                && plugin.is_persistent()
                && self.environment.run_services
                && plugin
                    .package
                    .manifest
                    .plugins
                    .iter()
                    .any(|need| need.id == *id)
            {
                self.start_service(plugin);
            }
        }
    }

    /// Stop an activation for good: refuse new calls, let running ones finish,
    /// cancel them, then stop every process.
    pub async fn stop(&self, plugin: &Plugin) {
        self.stop_within(plugin, DRAIN).await;
    }

    async fn stop_within(&self, plugin: &Plugin, drain: Duration) {
        self.scheduler.close(&plugin.id);
        if !plugin.is_persistent() || plugin.current.borrow().is_some() {
            plugin.set_state(PluginState::Stopping, None);
        }
        if !plugin.finished(drain).await {
            plugin.stopping.cancel();
            plugin
                .finished(CANCEL_GRACE.saturating_add(Duration::from_secs(1)))
                .await;
        }
        plugin.stopping.cancel();
        let service = lock(&plugin.service).take();
        if let Some(service) = service {
            service.stop.cancel();
            if service.task.await.is_err() {
                log::error!("The supervisor of plugin {} failed", plugin.id);
            }
        }
        plugin.stop_processes(STOP_GRACE).await;
        plugin.set_state(PluginState::Idle, None);
    }

    /// Stop everything within about `patience`.
    pub async fn shutdown(&self, patience: Duration) {
        self.jobs.cancel_all();
        let drain = patience.min(DRAIN);
        let entries = self.entries();
        let plugins = entries
            .values()
            .filter_map(|entry| entry.plugin.as_ref().ok());
        join_all(plugins.map(|plugin| self.stop_within(plugin, drain))).await;
    }

    /// Start one process of a plugin and hand it its streams.
    pub async fn start_process(self: &Arc<Self>, plugin: &Arc<Plugin>) -> Result<Arc<Process>> {
        let mut hello = plugin.hello();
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
        let process = Process::start(Launch {
            executable: plugin.executable(),
            hello,
            log: Arc::clone(&plugin.log),
            host: Arc::new(PluginHost::new(self, plugin)),
        })
        .await?;
        plugin.remember(&process);
        if let Some((endpoint, ingress)) = endpoint {
            let process = Arc::clone(&process);
            tokio::spawn(async move {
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
#[path = "../../tests/unit/plugins/engine.rs"]
mod tests;
