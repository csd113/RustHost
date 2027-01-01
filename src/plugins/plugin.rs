//! One activation of an installed plugin: its package, values and processes.

use std::{
    collections::BTreeMap,
    path::PathBuf,
    sync::{Arc, Mutex, MutexGuard, PoisonError},
    time::Duration,
};

use futures::future::join_all;
use rusthost_package::{
    id::PackageId,
    manifest::{HostCapability, Lifecycle, LimitKey, Operation, OperationKind},
    plugin::PluginPackage,
    signature::PublisherKey,
};
use rusthost_plugin::protocol::{Hello, Identity, PROTOCOL, ServiceState, Status};
use serde::{Deserialize, Serialize};
use tokio::{sync::watch, task::JoinHandle, time::timeout};
use tokio_util::sync::CancellationToken;

use super::{
    failure::{CallError, Result, code, refuse},
    installation::{generation::Generation, sources::SourceId, store::Approvals},
    jobs::scheduler::Capacity,
    supervision::process::{Process, clean},
};
use crate::{
    host::config::package::{Effective, Secrets, SettingsFile},
    platform::logging::PluginLog,
};

/// How long an idle on-demand process waits for the next call. Provisional.
const IDLE_REUSE: Duration = Duration::from_secs(10);
const IDLE_STOP: Duration = Duration::from_secs(2);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum PluginState {
    Disabled,
    Idle,
    Starting,
    Running,
    Stopping,
    BackingOff,
    Unhealthy,
    Unusable,
    /// Its settings and state were kept.
    Removed,
}

impl PluginState {
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Disabled => "disabled",
            Self::Idle => "idle",
            Self::Starting => "starting",
            Self::Running => "running",
            Self::Stopping => "stopping",
            Self::BackingOff => "backing off",
            Self::Unhealthy => "unhealthy",
            Self::Unusable => "unusable",
            Self::Removed => "removed",
        }
    }
}

#[derive(Debug, Clone)]
pub struct Health {
    pub state: PluginState,
    pub message: Option<String>,
    /// The last status a persistent plugin reported.
    pub status: Option<Status>,
    pub restarts: usize,
    pub last_failure: Option<String>,
    pub last_restart: Option<i64>,
}

impl Health {
    fn startup_complete(&self) -> bool {
        self.status.as_ref().is_none_or(|status| {
            !matches!(status.state, ServiceState::Starting | ServiceState::Failed)
        })
    }
}

/// Finished calls since this activation.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CallCounts {
    pub succeeded: u64,
    pub failed: u64,
    pub cancelled: u64,
    pub by_operation: BTreeMap<String, u64>,
}

struct Idle {
    number: u64,
    process: Arc<Process>,
}

/// Settings and their validation result are published together. Visitors
/// never need to re-read the operator's files to decide if a call may start.
pub(super) struct Configuration {
    pub values: Effective,
    pub ready: Result<()>,
}

impl Configuration {
    pub fn new(package: &PluginPackage, settings: &SettingsFile, secrets: &Secrets) -> Self {
        let problems = settings.problems(package, secrets);
        let ready = if problems.is_empty() {
            Ok(())
        } else {
            let details = problems
                .into_iter()
                .map(|problem| format!("{} {}", problem.key, problem.message))
                .collect::<Vec<_>>();
            Err(refuse(
                super::failure::SETTINGS_INVALID,
                format!(
                    "settings of {}: {}",
                    package.manifest.id,
                    details.join("; ")
                ),
            ))
        };
        Self {
            values: settings.effective(package, secrets),
            ready,
        }
    }
}

struct Pool {
    /// Settings changes and worker checkout/return share this lock.
    values: Arc<Effective>,
    ready: Result<()>,
    /// Captured before launching the service, through its last call.
    service_start: Option<Arc<Effective>>,
    idle: Vec<Idle>,
    /// Every process that may still exist, for monitoring and for the end.
    all: Vec<Arc<Process>>,
    next_number: u64,
}

pub struct ServiceTask {
    pub stop: CancellationToken,
    pub task: JoinHandle<()>,
}

pub struct Plugin {
    pub id: PackageId,
    pub package: PluginPackage,
    pub approved: Approvals,
    pub publisher: Option<PublisherKey>,
    pub source: Option<SourceId>,
    pub(super) generation: Generation,
    pub(super) component: std::sync::OnceLock<Result<Arc<super::component::Program>>>,
    pub(super) launches: Arc<tokio::sync::RwLock<()>>,
    pub(super) retiring: CancellationToken,
    pub state_dir: PathBuf,
    pub log: Arc<PluginLog>,
    health: Mutex<Health>,
    counts: Mutex<CallCounts>,
    pool: Mutex<Pool>,
    /// The process of a persistent plugin while it is ready.
    pub current: watch::Sender<Option<Arc<Process>>>,
    pub service: Mutex<Option<ServiceTask>>,
    active_calls: watch::Sender<usize>,
    /// Cancels every running call.
    pub stopping: CancellationToken,
}

pub fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// What an activation is made from.
pub struct Activation {
    pub package: PluginPackage,
    pub approved: Approvals,
    pub publisher: Option<PublisherKey>,
    pub source: Option<SourceId>,
    pub(super) generation: Generation,
    pub state_dir: PathBuf,
    pub log: Arc<PluginLog>,
    pub(super) configuration: Configuration,
}

impl Plugin {
    pub fn new(activation: Activation) -> Arc<Self> {
        let Activation {
            package,
            approved,
            publisher,
            source,
            generation,
            state_dir,
            log,
            configuration,
        } = activation;
        Arc::new(Self {
            id: package.manifest.id.clone(),
            package,
            approved,
            publisher,
            source,
            generation,
            component: std::sync::OnceLock::new(),
            launches: Arc::default(),
            retiring: CancellationToken::new(),
            state_dir,
            log,
            health: Mutex::new(Health {
                state: PluginState::Idle,
                message: None,
                status: None,
                restarts: 0,
                last_failure: None,
                last_restart: None,
            }),
            counts: Mutex::default(),
            pool: Mutex::new(Pool {
                values: Arc::new(configuration.values),
                ready: configuration.ready,
                service_start: None,
                idle: Vec::new(),
                all: Vec::new(),
                next_number: 0,
            }),
            current: watch::Sender::new(None),
            service: Mutex::new(None),
            active_calls: watch::Sender::new(0),
            stopping: CancellationToken::new(),
        })
    }

    pub const fn is_component(&self) -> bool {
        self.package.manifest.entry.is_component()
    }

    pub const fn is_persistent(&self) -> bool {
        matches!(
            self.package.manifest.entry.lifecycle(),
            Lifecycle::Persistent
        )
    }

    pub fn values(&self) -> Arc<Effective> {
        Arc::clone(&lock(&self.pool).values)
    }

    pub(super) fn configured(&self) -> Result<()> {
        lock(&self.pool).ready.clone()
    }

    pub fn capacity(&self) -> Capacity {
        let values = self.values();
        Capacity {
            jobs: values.limit(LimitKey::MaxConcurrentJobs),
            requests: values.limit(LimitKey::MaxConcurrentRequests),
        }
    }

    /// Persistent services keep the thread count from their greeting until restart.
    pub(super) fn worker_threads(&self) -> u64 {
        let pool = lock(&self.pool);
        pool.service_start
            .as_ref()
            .unwrap_or(&pool.values)
            .limit(LimitKey::WorkerThreads)
    }

    pub(super) fn restart_needed(&self) -> bool {
        let pool = lock(&self.pool);
        pool.service_start
            .as_ref()
            .is_some_and(|start| pool.values.needs_restart(&self.package, start))
    }

    /// Returns whether the service needs a restart to apply all saved values.
    pub(super) fn set_values(&self, configuration: Configuration) -> bool {
        let Configuration { values, ready } = configuration;
        let mut pool = lock(&self.pool);
        pool.ready = ready;
        let restart_needed = pool
            .service_start
            .as_ref()
            .is_some_and(|start| values.needs_restart(&self.package, start));
        if values == *pool.values {
            return restart_needed;
        }
        pool.values = Arc::new(values);
        if let Some(start) = &pool.service_start
            && let Some(process) = self.current.borrow().as_ref()
        {
            process.update_settings(pool.values.service_settings(&self.package, start));
        }
        let idle = std::mem::take(&mut pool.idle);
        drop(pool);
        for idle in idle {
            tokio::spawn(async move { idle.process.stop(IDLE_STOP).await });
        }
        restart_needed
    }

    pub async fn begin_service(&self) -> Arc<Effective> {
        // Serialize only this snapshot with settings publication. An edit
        // during the greeting can still use the captured restart-only values.
        let _launch = self.launches.write().await;
        let mut pool = lock(&self.pool);
        let values = Arc::clone(&pool.values);
        pool.service_start = Some(Arc::clone(&values));
        drop(pool);
        values
    }

    /// Publish a ready service only after catching up with edits made during
    /// launch. A failed launch or exit releases the startup snapshot.
    pub fn set_service(&self, process: Option<Arc<Process>>) {
        let mut pool = lock(&self.pool);
        if let Some(process) = &process {
            if let Some(start) = &pool.service_start
                && !Arc::ptr_eq(start, &pool.values)
            {
                process.update_settings(pool.values.service_settings(&self.package, start));
            }
        } else {
            pool.service_start = None;
        }
        self.current.send_replace(process);
        drop(pool);
    }

    /// Always check the next greeting. Only a live service can retain
    /// restart-only values from an earlier settings file.
    pub(super) fn check_frames(&self, values: &Effective) -> Result<()> {
        if self.is_component() {
            return Ok(());
        }
        let mut hello = self.hello(values);
        if self.approved.host.contains(&HostCapability::SiteIngress) {
            // Reserve the largest escaped local socket path and the hex token.
            hello.streams = Some(rusthost_plugin::protocol::StreamAccess {
                address: "\u{1}".repeat(108),
                tokens: BTreeMap::from([(
                    HostCapability::SiteIngress.label().to_owned(),
                    "0".repeat(64),
                )]),
            });
        }
        super::supervision::process::greeting_frame(hello, None)?;
        if self.is_persistent() {
            let pool = lock(&self.pool);
            // A supervisor waiting for a retry (or stopped after its last
            // retry) has no live settings and will take a fresh snapshot.
            let Some(start) = &pool.service_start else {
                return Ok(());
            };
            let start = Arc::clone(start);
            drop(pool);
            let settings = values.service_settings(&self.package, &start);
            rusthost_plugin::framing::encode(&rusthost_plugin::protocol::HostMessage::Settings(
                settings,
            ))
            .map_err(|_error| {
                refuse(
                    super::failure::SETTINGS_INVALID,
                    "the live plugin settings exceed the 1 MiB message limit",
                )
            })?;
        }
        Ok(())
    }

    pub fn hello(&self, values: &Effective) -> Hello {
        let manifest = &self.package.manifest;
        Hello {
            protocols: vec![PROTOCOL],
            plugin: Identity {
                id: manifest.id.to_string(),
                version: manifest.version.clone(),
            },
            state_dir: self.state_dir.to_string_lossy().into_owned(),
            limits: values.announced_limits(),
            settings: values.settings.clone(),
            secrets: values.secrets.clone(),
            streams: None,
        }
    }

    /// An operation that can be called, with its arguments checked.
    pub fn callable(&self, id: &str, args: &serde_json::Value) -> Result<Operation> {
        let operation = self
            .package
            .manifest
            .operation(id)
            .filter(|operation| operation.kind != OperationKind::Service)
            .ok_or_else(|| refuse(code::UNKNOWN_OPERATION, format!("{id} does not exist")))?;
        if !self.approved.operations.contains(&operation.id) {
            return Err(refuse(
                code::NOT_APPROVED,
                format!("{id} was not approved when the plugin was installed"),
            ));
        }
        let schema = operation
            .params
            .as_deref()
            .and_then(|file| self.package.schema(file));
        if let Some(Err(problems)) = schema.map(|schema| schema.check(args)) {
            return Err(refuse(code::INVALID_ARGUMENTS, problems.join("; ")));
        }
        Ok(operation.clone())
    }

    /// On-demand workers may be idle. A persistent dependency must have a
    /// live ready process, including between supervisor retries.
    pub(crate) fn available(&self) -> bool {
        if self.retiring.is_cancelled() || lock(&self.pool).ready.is_err() {
            return false;
        }
        if !self.is_persistent() {
            return lock(&self.health).state != PluginState::Unusable;
        }
        let live = self
            .current
            .borrow()
            .as_ref()
            .is_some_and(|process| !process.has_ended());
        let health = lock(&self.health);
        live && health.state == PluginState::Running && health.startup_complete()
    }

    pub fn health(&self) -> Health {
        let mut health = lock(&self.health).clone();
        if !self.is_persistent()
            && health.state == PluginState::Idle
            && *self.active_calls.borrow() > 0
        {
            health.state = PluginState::Running;
        }
        health
    }

    pub fn set_state(&self, state: PluginState, message: Option<String>) {
        let mut health = lock(&self.health);
        health.state = state;
        health.message = message;
    }

    pub(super) fn record_failure(&self, reason: &str, restarts: usize) {
        let mut health = lock(&self.health);
        health.restarts = restarts;
        health.last_failure = Some(clean(reason));
    }

    pub(super) fn record_restart(&self, previous: Option<Result<&Self, &CallError>>) {
        let failure = previous.and_then(|old| {
            let old = match old {
                Ok(plugin) => plugin,
                Err(error) => return Some((clean(&error.message), 0)),
            };
            let health = lock(&old.health);
            Some((health.last_failure.clone()?, health.restarts))
        });
        let mut health = lock(&self.health);
        health.last_restart = Some(time::OffsetDateTime::now_utc().unix_timestamp());
        if health.last_failure.is_none()
            && let Some((reason, retries)) = failure
        {
            health.last_failure = Some(reason);
            health.restarts = retries;
        }
    }

    pub(super) fn startup_complete(&self) -> bool {
        lock(&self.health).startup_complete()
    }

    /// Check and mark a service ready under the same lock as status reports.
    /// For a new installation, keep that lock until the record is renamed.
    pub(super) fn begin_publication(
        &self,
        service: Option<&Process>,
    ) -> Result<Option<MutexGuard<'_, Health>>> {
        let Some(process) = service else {
            return Ok(None);
        };
        let mut health = lock(&self.health);
        if process.has_ended() {
            return Err(refuse(
                code::UNAVAILABLE,
                "the plugin exited during startup",
            ));
        }
        if !health.startup_complete() {
            return Err(refuse(code::UNAVAILABLE, "the service is no longer ready"));
        }
        health.state = PluginState::Running;
        health.message = None;
        Ok(Some(health))
    }

    /// Keep a status report of a persistent plugin.
    ///
    /// # Errors
    /// Says why the plugin may not send this.
    pub fn report_status(&self, status: Status) -> std::result::Result<(), String> {
        let schema = self
            .package
            .manifest
            .operations
            .iter()
            .find_map(|operation| operation.status.as_deref())
            .and_then(|file| self.package.schema(file))
            .ok_or("a status from a plugin without a service")?;
        if let Some(data) = &status.data {
            schema
                .check(data)
                .map_err(|problems| format!("status data: {}", problems.join("; ")))?;
        }
        if status.state == ServiceState::Failed {
            log::warn!("Plugin {} reports a failure", self.id);
        }
        let mut health = lock(&self.health);
        if status.state == ServiceState::Failed {
            health.last_failure = Some("The service reported a failure".to_owned());
        }
        health.status = Some(status);
        drop(health);
        Ok(())
    }

    /// Inspect a report without copying its payload at each startup check.
    pub(super) fn read_status<T>(&self, read: impl FnOnce(&Status) -> T) -> Option<T> {
        lock(&self.health).status.as_ref().map(read)
    }

    /// Why the service said it failed, if it did.
    pub fn reported_failure(&self) -> Option<String> {
        self.read_status(|status| {
            let message = status.message.as_deref().map(clean)?;
            (status.state == ServiceState::Failed && !message.is_empty()).then_some(message)
        })?
    }

    pub fn clear_status(&self) {
        lock(&self.health).status = None;
    }

    pub fn counts(&self) -> CallCounts {
        lock(&self.counts).clone()
    }

    pub fn count_call<T>(&self, operation: &str, outcome: &Result<T>) {
        let mut counts = lock(&self.counts);
        let total = match outcome {
            Ok(_) => &mut counts.succeeded,
            Err(error) if error.code == code::CANCELLED => &mut counts.cancelled,
            Err(_) => &mut counts.failed,
        };
        *total = total.saturating_add(1);
        let calls = counts.by_operation.entry(operation.to_owned()).or_default();
        *calls = calls.saturating_add(1);
        drop(counts);
    }

    /// Count a running call until the guard is dropped.
    pub fn begin_call(self: &Arc<Self>) -> RunningCall {
        self.active_calls
            .send_modify(|active| *active = active.saturating_add(1));
        RunningCall(Arc::clone(self))
    }

    /// Wait until no call is running. Returns whether that happened in time.
    pub async fn finished(&self, patience: Duration) -> bool {
        let mut active = self.active_calls.subscribe();
        timeout(patience, active.wait_for(|active| *active == 0))
            .await
            .is_ok()
    }

    pub fn remember(&self, process: &Arc<Process>) {
        let mut pool = lock(&self.pool);
        pool.all.retain(|known| !known.has_ended());
        pool.all.push(Arc::clone(process));
    }

    pub fn take_idle(&self) -> (Arc<Effective>, Option<Arc<Process>>) {
        let mut pool = lock(&self.pool);
        let values = Arc::clone(&pool.values);
        while let Some(idle) = pool.idle.pop() {
            if !idle.process.has_ended() {
                return (values, Some(idle.process));
            }
        }
        (values, None)
    }

    /// Keep the worker briefly, or return it for shutdown if a settings
    /// change overtook the call.
    pub fn keep_idle(
        self: &Arc<Self>,
        process: Arc<Process>,
        values: &Arc<Effective>,
    ) -> Option<Arc<Process>> {
        let mut pool = lock(&self.pool);
        if !Arc::ptr_eq(&pool.values, values) {
            return Some(process);
        }
        let number = pool.next_number;
        pool.next_number = number.saturating_add(1);
        pool.idle.push(Idle { number, process });
        drop(pool);
        let plugin = Arc::downgrade(self);
        tokio::spawn(async move {
            tokio::time::sleep(IDLE_REUSE).await;
            let expired = plugin.upgrade().and_then(|plugin| {
                let mut pool = lock(&plugin.pool);
                let place = pool.idle.iter().position(|idle| idle.number == number)?;
                Some(pool.idle.remove(place).process)
            });
            if let Some(process) = expired {
                process.stop(IDLE_STOP).await;
            }
        });
        None
    }

    /// Process IDs for monitoring.
    pub fn pids(&self) -> Vec<u32> {
        lock(&self.pool)
            .all
            .iter()
            .filter(|process| !process.has_ended())
            .filter_map(|process| process.pid)
            .collect()
    }

    /// Stop every process that is left: politely first, then for good.
    pub async fn stop_processes(&self, patience: Duration) {
        let all = {
            let mut pool = lock(&self.pool);
            pool.idle.clear();
            std::mem::take(&mut pool.all)
        };
        join_all(all.iter().map(|process| process.stop(patience))).await;
    }
}

/// See [`Plugin::begin_call`].
pub struct RunningCall(Arc<Plugin>);

impl Drop for RunningCall {
    fn drop(&mut self) {
        self.0
            .active_calls
            .send_modify(|active| *active = active.saturating_sub(1));
    }
}
