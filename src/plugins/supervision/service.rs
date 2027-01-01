//! Keeps the process of a persistent plugin running.

use std::{sync::Arc, time::Duration};

use tokio::time::{Instant, sleep};
use tokio_util::sync::CancellationToken;

use super::{process::Process, restarts::RestartBudget};
use crate::plugins::{
    engine::Engine,
    plugin::{Plugin, PluginState, ServiceTask, lock},
};

/// Provisional times.
const PING_INTERVAL: Duration = Duration::from_secs(30);
const PING_PATIENCE: Duration = Duration::from_secs(10);

/// One bounded series of launch attempts per failed on-demand activation.
/// Retirement cancels and joins it just like the persistent supervisor.
pub fn retry_on_demand(engine: &Arc<Engine>, plugin: &Arc<Plugin>) {
    let mut task = lock(&plugin.service);
    if plugin.retiring.is_cancelled()
        || task
            .as_ref()
            .is_some_and(|running| !running.task.is_finished())
    {
        return;
    }
    let stop = plugin.retiring.child_token();
    let cancel = stop.clone();
    let owner = Arc::clone(engine);
    let worker = Arc::clone(plugin);
    let retry = async move {
        let mut budget = RestartBudget::default();
        while let Some(delay) = budget.failed(Instant::now()) {
            tokio::select! {
                () = cancel.cancelled() => return,
                () = sleep(delay) => {}
            }
            if worker.health().state != PluginState::Unusable {
                return;
            }
            worker.record_restart(None);
            let result = owner.retry_worker(&worker, &cancel).await;
            if cancel.is_cancelled() || worker.health().state != PluginState::Unusable {
                return;
            }
            match result {
                Ok(()) => {
                    worker.set_state(PluginState::Idle, None);
                    return;
                }
                Err(error) => {
                    worker.record_failure(&error.message, budget.count());
                    worker.set_state(PluginState::Unusable, Some(error.message));
                }
            }
        }
    };
    *task = Some(ServiceTask {
        stop,
        task: tokio::spawn(retry),
    });
}

pub fn spawn(engine: &Arc<Engine>, plugin: &Arc<Plugin>) -> ServiceTask {
    let stop = CancellationToken::new();
    let ready = plugin.current.borrow().clone();
    if ready.is_none() {
        plugin.set_state(PluginState::Starting, None);
    }
    let supervisor = Supervisor {
        engine: Arc::clone(engine),
        plugin: Arc::clone(plugin),
        stop: stop.clone(),
    };
    ServiceTask {
        stop,
        task: tokio::spawn(supervisor.run(ready)),
    }
}

struct Supervisor {
    engine: Arc<Engine>,
    plugin: Arc<Plugin>,
    stop: CancellationToken,
}

impl Supervisor {
    async fn run(self, mut ready: Option<Arc<Process>>) {
        let mut budget = RestartBudget::default();
        loop {
            // A live upgrade hands us the exact process that negotiated
            // readiness. Only later retries need a new launch.
            let started = if let Some(process) = ready.take() {
                Ok(process)
            } else {
                self.plugin.set_state(PluginState::Starting, None);
                self.plugin.clear_status();
                let values = self.plugin.begin_service().await;
                let started = self
                    .engine
                    .start_process(&self.plugin, &self.stop, &values)
                    .await;
                self.plugin.set_service(started.as_ref().ok().cloned());
                started
            };
            // The second one is for the operator only: a plugin may name addresses
            // in its own words, which do not belong in the log.
            let (reason, shown) = match started {
                Ok(process) => {
                    self.plugin.set_state(PluginState::Running, None);
                    self.watch(&process).await;
                    self.plugin.set_service(None);
                    if self.stop.is_cancelled() {
                        self.plugin.set_state(PluginState::Stopping, None);
                        // The engine stops all remembered processes with the
                        // time left on its single shutdown deadline.
                        return;
                    }
                    let reason = process.failure().map_or_else(
                        || "the plugin ended unexpectedly".to_owned(),
                        |reason| format!("the plugin was stopped: {reason}"),
                    );
                    let shown = self.plugin.reported_failure().map_or_else(
                        || reason.clone(),
                        |said| format!("{reason}. Plugin report: {said}"),
                    );
                    (reason, shown)
                }
                Err(_) if self.stop.is_cancelled() => return,
                Err(error) => (error.message.clone(), error.message),
            };
            let delay = budget.failed(Instant::now());
            // Keep the host's diagnosis, never the plugin's private status payload.
            self.plugin.record_failure(&reason, budget.count());
            let Some(delay) = delay else {
                log::error!(
                    "Plugin {} failed too often and stays stopped: {reason}",
                    self.plugin.id
                );
                self.plugin.set_state(
                    PluginState::Unhealthy,
                    Some(format!("{shown}. Automatic restarts stopped after repeated failures. Restart the plugin manually")),
                );
                self.stop.cancelled().await;
                return;
            };
            log::warn!(
                "Plugin {} will restart in {} ms: {reason}",
                self.plugin.id,
                delay.as_millis()
            );
            self.plugin.set_state(PluginState::BackingOff, Some(shown));
            tokio::select! {
                () = self.stop.cancelled() => return,
                () = sleep(delay) => {}
            }
            self.plugin.record_restart(None);
        }
    }

    /// Return once the process has ended or the plugin has to stop.
    async fn watch(&self, process: &Process) {
        loop {
            tokio::select! {
                () = self.stop.cancelled() => return,
                () = process.ended() => return,
                () = sleep(PING_INTERVAL) => {}
            }
            tokio::select! {
                () = self.stop.cancelled() => return,
                answers = process.ping(PING_PATIENCE) => if !answers {
                    log::warn!("Plugin {} does not answer and is stopped", self.plugin.id);
                    process.fail("the plugin isn’t responding".to_owned()).await;
                    return;
                },
            }
        }
    }
}
