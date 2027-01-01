//! The administration page: a listener, router and account of its own.
//!
//! It shares no socket, handler, limit or session with the public site, and
//! plugins cannot reach it: Tor and other ingress lead to the site only. It is
//! a client of the management service, as the command line and the terminal
//! console are. If it fails, everything else goes on, and it works while
//! plugins or the application do not.

pub mod access;
mod actions;
mod connection;
mod folders;
mod operations;
pub mod policy;
mod router;
mod status;
mod uploads;
mod watch;

use std::{path::PathBuf, sync::Arc, time::Duration};

use dashmap::DashMap;
use tokio::{
    net::TcpListener,
    sync::Semaphore,
    task::{JoinHandle, JoinSet},
    time::Instant,
};
use tokio_rustls::TlsAcceptor;

use self::{
    access::Access,
    actions::{Action, Context, EngineAction},
    folders::Folders,
    operations::{Operation, Operations},
    policy::Entrance,
    uploads::Uploads,
    watch::Watch,
};
use crate::{
    host::{
        config::{Config, loader::Origins},
        runtime::{
            metrics::SharedMetrics,
            shutdown::{Shutdown, deadline, drain_tasks},
            status::{ListenerStatus, RuntimeState},
        },
    },
    management::{Management, maintenance::Maintenance},
    plugins::failure::Result,
    server::{
        admission::admit_connection,
        listeners::{ConnectionBudget, ListenerContext, accept_connections},
        tls::{self, CertificateSource},
    },
};

const LABEL: &str = "Administration page";
const MAX_CONNECTIONS: usize = 64;
/// One computer must not take all of them.
const MAX_CONNECTIONS_PER_IP: u32 = 32;
/// How long to wait before a listener that failed is tried again.
const RETRY: Duration = Duration::from_secs(15);
/// Answers take a moment, and a file can be sent again. Nothing here may hold up
/// the end of `RustHost` as long as a download of a visitor may.
const MAX_GRACE: Duration = Duration::from_secs(3);

/// What the page works with.
struct Admin {
    access: Arc<Access>,
    management: Management,
    config: Arc<Config>,
    hosting: tokio::sync::watch::Receiver<(Arc<Config>, Origins)>,
    maintenance: tokio::sync::mpsc::Sender<Maintenance>,
    state: RuntimeState,
    metrics: SharedMetrics,
    uploads: Uploads,
    operations: Operations,
    watch: Arc<Watch>,
    folders: Folders,
}

impl Admin {
    /// Begin an action. It goes on whether or not anybody waits for it.
    async fn start(self: &Arc<Self>, action: Action, session: String) -> Result<Arc<Operation>> {
        let (about, affected) = action.about();
        let shows_settings = action.shows_settings();
        let replacing = matches!(
            action,
            Action::Engine(EngineAction::Restart(_) | EngineAction::Commit(_))
        );
        let operation = self.operations.start(about)?;
        let (admin, running) = (Arc::clone(self), Arc::clone(&operation));
        tokio::spawn(async move {
            let config = Arc::clone(&admin.hosting.borrow().0);
            let mut outcome = action
                .run(Context {
                    session: &session,
                    maintenance: &admin.maintenance,
                    management: &admin.management,
                    uploads: &admin.uploads,
                    limits: &config.packages,
                    operation: &running,
                })
                .await;
            if let Ok(value) = &mut outcome {
                if shows_settings {
                    admin.folders.hide_in_settings(value);
                } else {
                    admin.folders.hide(value);
                }
            }
            admin.watch.refresh(affected);
            running.finish(outcome);
        });
        // During a long drain or startup check the previous service may
        // already be unavailable. Refresh once, independently of viewer polls.
        if !operation.settle().await && replacing {
            self.watch.refresh(affected);
        }
        Ok(operation)
    }
}

/// The running page. Whoever holds it stops it.
pub struct Running {
    task: JoinHandle<()>,
    hosting: tokio::sync::watch::Sender<(Arc<Config>, Origins)>,
    access: Arc<Access>,
}

impl Running {
    pub(crate) fn hosting_settings(&self, config: Arc<Config>, origins: Origins) {
        self.hosting.send_replace((config, origins));
    }

    /// Start in the background. Nothing here can fail the start of `RustHost`.
    pub(crate) fn start(
        context: &ListenerContext,
        origins: Origins,
        management: Management,
        access: Arc<Access>,
        maintenance: tokio::sync::mpsc::Sender<Maintenance>,
    ) -> Self {
        let (hosting, settings) =
            tokio::sync::watch::channel((Arc::clone(&context.config), origins));
        let data_dir = context.data_dir.clone();
        let home = std::env::home_dir().filter(|home| home.parent().is_some());
        let admin = Arc::new(Admin {
            access: Arc::clone(&access),
            management,
            config: Arc::clone(&context.config),
            hosting: settings,
            maintenance,
            state: context.state.clone(),
            metrics: Arc::clone(&context.metrics),
            uploads: Uploads::new(&data_dir),
            operations: Operations::default(),
            watch: Arc::new(Watch::new()),
            folders: Folders::new(&data_dir, home.as_deref()),
        });
        access.set_listener(ListenerStatus::Starting, false);
        Self {
            hosting,
            task: tokio::spawn(run(admin, data_dir, context.shutdown.clone())),
            access,
        }
    }

    /// Wait a moment for open requests, never longer than `grace`, and end every
    /// task.
    pub async fn stop(self, started: Instant, grace: Duration) {
        let Self {
            mut task,
            access,
            hosting: _,
        } = self;
        // The task itself drains until the same deadline.
        let end = deadline(
            started,
            grace.min(MAX_GRACE).saturating_add(Duration::from_secs(1)),
        );
        if tokio::time::timeout_at(end, &mut task).await.is_err() {
            task.abort();
            log::warn!("{LABEL} was aborted at its shutdown deadline");
        }
        access.set_listener(ListenerStatus::Stopped, false);
    }
}

async fn run(admin: Arc<Admin>, data_dir: PathBuf, mut shutdown: Shutdown) {
    let cleaning = Arc::clone(&admin);
    if tokio::task::spawn_blocking(move || cleaning.uploads.clear())
        .await
        .is_err()
    {
        log::warn!("Old uploads could not be deleted");
    }
    let mut watching = JoinSet::new();
    admin
        .watch
        .start(&admin.access, &admin.management, &data_dir, &mut watching);
    let cleaning = Arc::clone(&admin);
    watching.spawn(async move { cleaning.uploads.keep_clean().await });
    let mut last_problem = String::new();
    loop {
        let Err(problem) = listen(&admin, &data_dir, &mut shutdown).await else {
            return;
        };
        if problem != last_problem {
            log::error!("{LABEL} is not available: {problem}");
        }
        admin
            .access
            .set_listener(ListenerStatus::Failed(problem.clone()), false);
        last_problem = problem;
        // The operator may free the port or change the sign-in meanwhile.
        tokio::select! {
            _ = shutdown.wait() => return,
            () = tokio::time::sleep(RETRY) => {}
        }
    }
}

/// Serve the page until shutdown.
async fn listen(
    admin: &Arc<Admin>,
    data_dir: &std::path::Path,
    shutdown: &mut Shutdown,
) -> std::result::Result<(), String> {
    let entrance = Entrance::new(&admin.config)?;
    let (account, acceptor) = if entrance.is_remote {
        let account = admin.access.remote_bind().await?;
        (
            Some(account),
            Some(certificate(&admin.config, data_dir).await?),
        )
    } else {
        (None, None)
    };
    let listener = TcpListener::bind(entrance.address).await.map_err(|error| {
        format!(
            "cannot listen on {}: {error}; choose another [admin] port",
            entrance.address
        )
    })?;
    drop(account);
    let address = listener.local_addr().map_err(|error| error.to_string())?;
    admin
        .access
        .set_listener(ListenerStatus::Listening(address), entrance.is_remote);
    log::info!("{LABEL} is ready");
    let budget = ConnectionBudget {
        semaphore: Arc::new(Semaphore::new(MAX_CONNECTIONS)),
        per_ip_map: Arc::new(DashMap::new()),
    };
    let entrance = Arc::new(entrance);
    let mut connections = JoinSet::new();
    let ending = shutdown.clone();
    let started = accept_connections(
        &listener,
        LABEL,
        &mut connections,
        shutdown,
        |stream, peer, tasks| {
            let Ok(admission) = admit_connection(
                &budget.semaphore,
                &budget.per_ip_map,
                peer.ip(),
                MAX_CONNECTIONS_PER_IP,
            ) else {
                log::warn!("{LABEL}: connection limit reached; dropping connection");
                return;
            };
            let (admin, entrance) = (Arc::clone(admin), Arc::clone(&entrance));
            let (acceptor, ending) = (acceptor.clone(), ending.clone());
            tasks.spawn(async move {
                connection::serve(stream, peer.ip(), acceptor, admin, entrance, ending).await;
                drop(admission);
            });
        },
    )
    .await
    .map_err(|error| format!("accepting connections failed: {error}"))?;
    drop(listener);
    let grace = Duration::from_secs(admin.config.server.shutdown_grace_secs);
    drain_tasks(
        &mut connections,
        deadline(started, grace.min(MAX_GRACE)),
        LABEL,
    )
    .await;
    Ok(())
}

async fn certificate(
    config: &Config,
    data_dir: &std::path::Path,
) -> std::result::Result<TlsAcceptor, String> {
    let source = config
        .tls
        .manual_cert
        .as_ref()
        .map(CertificateSource::Manual)
        .ok_or("other computers may connect only with [tls.manual_cert]")?;
    tls::prepare(source, data_dir)
        .await
        .map(|tls| tls.acceptor)
        .map_err(|error| error.to_string())
}
