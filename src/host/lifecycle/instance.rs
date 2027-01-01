//! One running server: prepare, start, serve events, stop.

mod maintenance;

use std::{path::PathBuf, sync::Arc, time::Duration};

use dashmap::DashMap;
use futures::{Stream, StreamExt as _};
use tokio::sync::{Semaphore, mpsc, watch};
use tokio_util::sync::CancellationToken;

use super::{
    headless,
    reload::{Reload, SiteReloads},
    services::Services,
};
use crate::{
    AppError, Result,
    admin::access::Access,
    app::{Mode, ModeWatch, lifecycle::activate, web::sessions::VisitorKeys},
    console::{
        self, ConsoleHandle,
        keys::{Action, KeyEvent},
        pages,
        reports::ReportJobs,
        state::{ConsoleState, StatusMessage},
    },
    host::{
        config::{Config, PackagesConfig, loader::Origins},
        runtime::{
            metrics::Metrics, shutdown::Shutdown, single_flight::JobLost, status::RuntimeState,
        },
    },
    management::{Management, Request},
    platform::{logging, os::browser::open_browser},
    server::{
        listeners::{ConnectionBudget, ListenerContext},
        site::SiteSnapshot,
    },
};

const RELOAD_STATUS_DURATION: Duration = Duration::from_secs(3);

/// Everything decided before the first service starts.
pub(super) struct Launch {
    pub(super) config: Arc<Config>,
    pub(super) data_dir: PathBuf,
    /// Absent for `--serve`, which has no settings file.
    pub(super) settings_path: Option<PathBuf>,
    /// Which settings do not have their defaults.
    pub(super) origins: Origins,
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

    let mut stop = std::pin::pin!(stop);
    let outcome = match tokio::select! {
        biased;
        () = &mut stop => Ok(None),
        result = prepare(launch, &runtime, &console, shutdown.clone(), &mut services) => result.map(Some),
    } {
        Ok(Some(mut host)) => host.serve(&mut services, stop, reload_requests).await,
        Ok(None) => Ok(()),
        Err(error) => Err(error),
    };
    let stopped = services
        .shutdown(&config, &runtime, &console, &shutdown, &trigger)
        .await;
    outcome.and(stopped)
}

/// Resolve the deployment before any listener can publish private files.
fn initial_gate(data: &std::path::Path, managed: bool) -> Result<(activate::Gate, bool)> {
    if !managed {
        return Ok((Arc::new(watch::Sender::new(Mode::Static)), false));
    }
    let records = crate::app::record::Records::new(data);
    let problem = |error: crate::management::CallError| AppError::ConfigLoad(error.message);
    let restore = records.restore().map_err(problem)?;
    if let Some(intent) = &restore {
        records.finish_restore(intent).map_err(problem)?;
    }
    Ok((activate::gate(data), restore.is_some()))
}

struct Hosting<'a> {
    context: ListenerContext,
    events: EventLoop<'a>,
    requests: mpsc::Receiver<crate::management::maintenance::Maintenance>,
    settings: Option<PathBuf>,
}

async fn prepare<'a>(
    launch: Launch,
    runtime: &'a RuntimeState,
    console: &'a ConsoleHandle,
    shutdown: Shutdown,
    services: &mut Services,
) -> Result<Hosting<'a>> {
    let Launch {
        config,
        data_dir,
        settings_path,
        origins,
        offer_tor,
    } = launch;
    let (gate, restored) = initial_gate(&data_dir, settings_path.is_some())?;
    // Subscribe before starting services so even a fast activation is seen.
    let mode = gate.subscribe();
    let is_static = matches!(*mode.borrow(), Mode::Static);
    let site = prepare_site(
        Arc::clone(&config),
        data_dir.clone(),
        settings_path.clone(),
        is_static,
    )
    .await?;
    runtime.set_site(site.active());
    if let Err(error) = logging::init_access_log(&config.logging, &data_dir) {
        log::warn!("Could not initialise access log: {error}");
    }
    let (site_tx, site_watch) = watch::channel(site);
    let mut context = ListenerContext {
        state: runtime.clone(),
        metrics: Arc::new(Metrics::new()),
        data_dir,
        shutdown: services.hosting_signal(),
        site_watch,
        gate: Arc::clone(&gate),
        visitors: VisitorKeys::new().map_err(|error| AppError::ServerStartup(error.message))?,
        budget: ConnectionBudget {
            semaphore: Arc::new(Semaphore::new(connection_limit(&config)?)),
            per_ip_map: Arc::new(DashMap::new()),
        },
        config,
    };
    services.start(&context).await?;
    let (sender, requests) = mpsc::channel(1);
    let management = if let Some(path) = &settings_path {
        let access = open_access(context.data_dir.clone()).await?;
        let management =
            services.start_plugins(&context, path.clone(), restored, Arc::clone(&access));
        // The operator listener and console live for the entire instance.
        context.shutdown = shutdown;
        services.start_admin(&context, origins, management.clone(), access, sender);
        Some(management)
    } else {
        None
    };
    let keys = if context.config.console.interactive {
        if offer_tor {
            console.update(ConsoleState::offer_tor);
        }
        let (opened, keys) = console::start(console, &context, management.clone())?;
        services.console = Some(opened);
        Some(keys)
    } else {
        None
    };
    runtime.set_ready(true);
    if keys.is_none() {
        let admin = match &management {
            Some(management) => management.admin_url().await,
            None => None,
        };
        headless::announce(
            &context.config,
            &runtime.snapshot(),
            &context.data_dir,
            admin.as_deref(),
        );
    }
    if context.config.server.open_browser_on_start {
        open_local_site(runtime);
    }

    let events = EventLoop {
        console,
        runtime,
        keys,
        reloads: site_reloads(&context, settings_path.clone(), management.clone()),
        reports: ReportJobs::new(
            &context,
            settings_path.clone(),
            management.as_ref().map(Management::access),
        ),
        management,
        packages: context.config.packages.clone(),
        site: site_tx,
        mode,
    };
    Ok(Hosting {
        context,
        events,
        requests,
        settings: settings_path,
    })
}

pub(super) fn connection_limit(config: &Config) -> Result<usize> {
    usize::try_from(config.server.max_connections)
        .map_err(|error| AppError::ConfigLoad(format!("invalid [server] max_connections: {error}")))
}

async fn open_access(data_dir: PathBuf) -> Result<Arc<Access>> {
    tokio::task::spawn_blocking(move || Access::open(&data_dir))
        .await
        .map_err(|error| AppError::ServerStartup(format!("the account task failed: {error}")))?
        .map(Arc::new)
        .map_err(|error| AppError::ServerStartup(error.message))
}

fn site_reloads(
    context: &ListenerContext,
    settings: Option<PathBuf>,
    management: Option<Management>,
) -> SiteReloads {
    let config = Arc::clone(&context.config);
    let data_dir = context.data_dir.clone();
    let mode = context.gate.subscribe();
    SiteReloads::new(config.site.rescan_interval_secs, move || {
        // Decide when the job actually starts. A queued request can span
        // activation or removal of an application.
        if !matches!(*mode.borrow(), Mode::Static)
            && let Some(manager) = management.clone()
        {
            return tokio::spawn(async move {
                let silent = Arc::new(|_, _| {});
                let cancel = CancellationToken::new();
                let result = manager.handle(Request::ReloadApp, silent, cancel).await;
                Reload::Application(result.map(drop).map_err(|error| error.message))
            });
        }
        let (config, data_dir, settings) =
            (Arc::clone(&config), data_dir.clone(), settings.clone());
        tokio::task::spawn_blocking(move || {
            Reload::Static(SiteSnapshot::prepare(
                &config,
                &data_dir,
                settings.as_deref(),
            ))
        })
    })
}

async fn prepare_site(
    config: Arc<Config>,
    data_dir: PathBuf,
    settings: Option<PathBuf>,
    is_static: bool,
) -> Result<Arc<SiteSnapshot>> {
    tokio::task::spawn_blocking(move || {
        match SiteSnapshot::prepare(&config, &data_dir, settings.as_deref()) {
            Err(error) if !is_static => {
                log::warn!("The site folder cannot be served as it is: {error}");
                Ok(SiteSnapshot::unprepared(&config, &data_dir))
            }
            site => site,
        }
    })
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
    packages: PackagesConfig,
    site: watch::Sender<Arc<SiteSnapshot>>,
    mode: ModeWatch,
}

impl EventLoop<'_> {
    /// Returns when the operator quits.
    async fn run(&mut self, mut reload_requests: impl Stream<Item = ()> + Unpin) {
        let running = self.runtime.read().ready;
        loop {
            tokio::select! {
                key = next_key(&mut self.keys) => {
                    if let Some(key) = key {
                        if self.handle_key(key) {
                            return;
                        }
                    } else {
                        log::warn!("The console has closed. The server keeps running.");
                        self.keys = None;
                    }
                }
                Some(()) = reload_requests.next() => {
                    self.request_reload();
                }
                Ok(()) = self.mode.changed(), if running => self.follow_mode(),
                prepared = self.reloads.next(), if running => self.publish(prepared),
                report = self.reports.next() => {
                    if let Some(report) = report {
                        self.console.update(|state| state.apply_report(report));
                    }
                }
            }
        }
    }

    fn request_reload(&mut self) {
        if self.runtime.read().ready {
            self.reloads.request();
        } else {
            let message = "Hosting is stopped. Run recovery before reloading.";
            log::warn!("{message}");
            self.console
                .update(|state| state.message = Some(StatusMessage::persistent(message.into())));
        }
    }

    /// Returns `true` to quit.
    fn handle_key(&mut self, key: KeyEvent) -> bool {
        let action = self.console.update(|state| state.handle_key(key));
        match action {
            Action::None => {}
            Action::Quit => return true,
            Action::ReloadSite => self.request_reload(),
            Action::OpenBrowser => open_local_site(self.runtime),
            Action::Collect(request) => self.reports.request(request),
            Action::ManageAdmin(request) => {
                pages::admin::run(self.console, self.management.as_ref(), request);
            }
            Action::ManageApp(job) => {
                let management = self.management.as_ref();
                pages::app::run(self.console, management, &self.packages, job);
            }
            Action::Manage(request) => {
                pages::plugins::run(self.console, self.management.as_ref(), request);
            }
        }
        false
    }

    /// An application was started or stopped, or has new public files.
    fn follow_mode(&mut self) {
        let site = match &*self.mode.borrow_and_update() {
            Mode::Static => None,
            Mode::Closed => return,
            Mode::Active(app) => Some(app.site()),
        };
        match site {
            Some(site) => self.runtime.set_site(site.active()),
            None => self.reloads.request(),
        }
    }

    fn publish(&self, prepared: std::result::Result<Reload, JobLost>) {
        let is_static = matches!(*self.mode.borrow(), Mode::Static);
        let message = match prepared {
            // A change of mode owns publication and requests a fresh static
            // scan when needed. Never publish an obsolete result.
            Ok(Reload::Static(_)) if !is_static => return,
            Ok(Reload::Application(_)) if is_static => return,
            Ok(Reload::Application(Ok(()))) => {
                StatusMessage::temporary("Reload complete".to_owned(), RELOAD_STATUS_DURATION)
            }
            Ok(Reload::Application(Err(reason))) => {
                StatusMessage::persistent(format!("The application is unavailable: {reason}"))
            }
            Err(JobLost) => {
                log::warn!("The reload stopped unexpectedly");
                StatusMessage::persistent("The reload stopped unexpectedly".to_owned())
            }
            Ok(Reload::Static(Ok(site))) => {
                let active = site.active();
                let message = format!("Reload complete: {}", active.counts);
                self.site.send_replace(site);
                self.runtime.set_site(active);
                log::info!("{message}");
                StatusMessage::temporary(message, RELOAD_STATUS_DURATION)
            }
            Ok(Reload::Static(Err(reason))) => {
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
