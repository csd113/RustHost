//! One running server: prepare, start, serve events, stop.

use std::{path::PathBuf, sync::Arc, time::Duration};

use dashmap::DashMap;
use futures::{Stream, StreamExt as _};
use tokio::sync::{Semaphore, mpsc, watch};

use super::{headless, reload::SiteReloads, services::Services};
use crate::{
    AppError, Result,
    config::Config,
    console::{
        self, ConsoleHandle,
        keys::{Action, KeyEvent},
        pages,
        reports::ReportJobs,
        state::{ConsoleState, StatusMessage},
    },
    logging,
    management::Management,
    platform::browser::open_browser,
    runtime::{
        metrics::{Metrics, format_bytes},
        shutdown::Shutdown,
        status::RuntimeState,
    },
    server::listeners::{ConnectionBudget, ListenerContext},
    site::SiteSnapshot,
};

const RELOAD_STATUS_DURATION: Duration = Duration::from_secs(3);

/// Everything decided before the first service starts.
pub(super) struct Launch {
    pub(super) config: Arc<Config>,
    pub(super) data_dir: PathBuf,
    /// Absent for `--serve`, which has no settings file.
    pub(super) settings_path: Option<PathBuf>,
    /// Whether the console begins with the offer of Tor hosting.
    pub(super) offer_tor: bool,
}

/// Run until `stop` resolves, the operator quits, or a required service fails.
///
/// `stop` is honoured at every stage. Cancelling startup drops only the wait:
/// whatever already started is owned by `services` and is stopped below.
pub(super) async fn serve_until(
    launch: Launch,
    stop: impl Future<Output = ()>,
    reload_requests: impl Stream<Item = ()> + Unpin,
) -> Result<()> {
    let config = Arc::clone(&launch.config);
    log::info!("RustHost starting — version {}", env!("CARGO_PKG_VERSION"));
    if config.server.bind.is_unspecified() {
        log::warn!(
            "[server] bind = \"{}\" — server is reachable on all interfaces.",
            config.server.bind
        );
    }

    let (trigger, signal) = watch::channel(false);
    let shutdown = Shutdown::from_receiver(signal);
    let runtime = RuntimeState::default();
    let console = ConsoleHandle::default();
    let mut services = Services::default();

    let outcome = {
        let work = operate(
            launch,
            &runtime,
            &console,
            shutdown.clone(),
            &mut services,
            reload_requests,
        );
        tokio::select! {
            biased;
            () = stop => Ok(()),
            result = work => result,
        }
    };
    let stopped = services
        .shutdown(&config, &runtime, &console, &shutdown, &trigger)
        .await;
    outcome.and(stopped)
}

async fn operate(
    launch: Launch,
    runtime: &RuntimeState,
    console: &ConsoleHandle,
    shutdown: Shutdown,
    services: &mut Services,
    reload_requests: impl Stream<Item = ()> + Unpin,
) -> Result<()> {
    let Launch {
        config,
        data_dir,
        settings_path,
        offer_tor,
    } = launch;
    let has_plugins = settings_path.is_some();
    let site = prepare_site(Arc::clone(&config), data_dir.clone()).await?;
    runtime.set_site(site.active());
    if let Err(error) = logging::init_access_log(&config.logging, &data_dir) {
        log::warn!("Could not initialise access log: {error}");
    }
    let (site_tx, site_watch) = watch::channel(site);
    let context = ListenerContext {
        state: runtime.clone(),
        metrics: Arc::new(Metrics::new()),
        data_dir,
        shutdown,
        site_watch,
        budget: ConnectionBudget {
            semaphore: Arc::new(Semaphore::new(connection_limit(&config)?)),
            per_ip_map: Arc::new(DashMap::new()),
        },
        config,
    };
    services.start(&context).await?;
    let management = has_plugins.then(|| services.start_plugins(&context));
    let keys = if context.config.console.interactive {
        if offer_tor {
            console.update(ConsoleState::offer_tor);
        }
        let keys = console::start(console, &context, &mut services.console_tasks)?;
        if let Some(management) = &management {
            services.console_tasks.spawn(pages::tor::follow(
                console.clone(),
                management.clone(),
                context.shutdown.clone(),
            ));
        }
        Some(keys)
    } else {
        None
    };
    runtime.set_ready(true);
    if keys.is_none() {
        headless::announce(&context.config, &runtime.snapshot(), &context.data_dir);
    }
    if context.config.server.open_browser_on_start {
        open_local_site(runtime);
    }

    let events = EventLoop {
        console,
        runtime,
        keys,
        reloads: {
            let (config, data_dir) = (Arc::clone(&context.config), context.data_dir.clone());
            SiteReloads::new(context.config.site.rescan_interval_secs, move || {
                SiteSnapshot::prepare(&config, &data_dir)
            })
        },
        reports: ReportJobs::new(&context, settings_path),
        management,
        site: site_tx,
    };
    tokio::select! {
        result = services.wait_for_failure(runtime) => result,
        () = events.run(reload_requests) => Ok(()),
    }
}

pub(super) fn connection_limit(config: &Config) -> Result<usize> {
    usize::try_from(config.server.max_connections)
        .map_err(|error| AppError::ConfigLoad(format!("invalid [server] max_connections: {error}")))
}

async fn prepare_site(config: Arc<Config>, data_dir: PathBuf) -> Result<Arc<SiteSnapshot>> {
    tokio::task::spawn_blocking(move || SiteSnapshot::prepare(&config, &data_dir))
        .await
        .map_err(|error| AppError::ConfigLoad(format!("site preparation task failed: {error}")))?
}

fn open_local_site(runtime: &RuntimeState) {
    let url = runtime.read().local_url();
    if let Some(url) = url {
        open_browser(&url);
    }
}

/// Reacts to keys, signals and finished background work. Nothing here blocks:
/// slow work runs in `reloads` and `reports`, so input stays responsive.
struct EventLoop<'a> {
    console: &'a ConsoleHandle,
    runtime: &'a RuntimeState,
    keys: Option<mpsc::Receiver<KeyEvent>>,
    reloads: SiteReloads,
    reports: ReportJobs,
    /// Absent for `--serve`, which has no plugins.
    management: Option<Management>,
    site: watch::Sender<Arc<SiteSnapshot>>,
}

impl EventLoop<'_> {
    /// Returns when the operator quits.
    async fn run(mut self, mut reload_requests: impl Stream<Item = ()> + Unpin) {
        loop {
            tokio::select! {
                key = next_key(&mut self.keys) => {
                    if let Some(key) = key {
                        if self.handle_key(key) {
                            return;
                        }
                    } else {
                        log::warn!("Console input stopped — press Ctrl-C to quit.");
                        self.keys = None;
                    }
                }
                Some(()) = reload_requests.next() => {
                    log::info!("SIGHUP received — reloading site state.");
                    self.reloads.request();
                }
                prepared = self.reloads.next() => self.publish(prepared),
                report = self.reports.next() => {
                    if let Some(report) = report {
                        self.console.update(|state| state.apply_report(report));
                    }
                }
            }
        }
    }

    /// Returns `true` to quit.
    fn handle_key(&mut self, key: KeyEvent) -> bool {
        let action = self.console.update(|state| state.handle_key(key));
        match action {
            Action::None => {}
            Action::Quit => return true,
            Action::ReloadSite => self.reloads.request(),
            Action::OpenBrowser => open_local_site(self.runtime),
            Action::Collect(request) => self.reports.request(request),
            Action::Manage(request) => {
                pages::plugins::run(self.console, self.management.as_ref(), request);
            }
        }
        false
    }

    fn publish(&self, prepared: std::result::Result<Arc<SiteSnapshot>, String>) {
        let message = match prepared {
            Ok(site) => {
                let active = site.active();
                let message = format!(
                    "Reload complete: {} files, {}",
                    active.file_count,
                    format_bytes(active.total_bytes)
                );
                self.site.send_replace(site);
                self.runtime.set_site(active);
                log::info!("{message}");
                StatusMessage::temporary(message, RELOAD_STATUS_DURATION)
            }
            Err(reason) => {
                log::warn!("Site reload failed; still serving the previous site: {reason}");
                StatusMessage::persistent(format!(
                    "Reload failed; still serving the previous site: {reason}"
                ))
            }
        };
        self.console.update(|state| state.message = Some(message));
    }
}

/// Pends forever once input has ended, instead of yielding `None` repeatedly.
async fn next_key(keys: &mut Option<mpsc::Receiver<KeyEvent>>) -> Option<KeyEvent> {
    match keys {
        Some(keys) => keys.recv().await,
        None => std::future::pending().await,
    }
}

#[cfg(test)]
#[path = "../../tests/unit/lifecycle/instance.rs"]
mod tests;
