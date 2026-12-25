//! Static-site listener binding, admission, connections, and drain.

use dashmap::DashMap;
use std::{
    net::{IpAddr, SocketAddr},
    path::PathBuf,
    sync::{Arc, atomic::AtomicU32},
    time::Duration,
};
use tokio::{
    net::{TcpListener, TcpStream},
    sync::{Semaphore, watch},
    task::JoinSet,
    time::Instant,
};
use tokio_rustls::TlsAcceptor;

use super::{
    admission::{AdmissionRejection, admit_connection},
    handler,
    plan::ListenerPlan,
};
use crate::{
    AppError, Result,
    app::{activate::Gate, sessions::VisitorKeys},
    config::Config,
    plugins::engine::SiteIngress,
    runtime::{
        metrics::SharedMetrics,
        shutdown::{ServiceOutcome, Shutdown, deadline, drain_tasks},
        status::{ListenerRole, ListenerStatus, RuntimeState},
    },
    site::SiteSnapshot,
    storage::layout,
};

const TLS_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

#[derive(Clone)]
pub struct ConnectionBudget {
    pub semaphore: Arc<Semaphore>,
    pub per_ip_map: Arc<DashMap<IpAddr, Arc<AtomicU32>>>,
}

#[derive(Clone)]
pub struct ListenerContext {
    pub config: Arc<Config>,
    pub state: RuntimeState,
    pub metrics: SharedMetrics,
    pub data_dir: PathBuf,
    pub shutdown: Shutdown,
    pub site_watch: watch::Receiver<Arc<SiteSnapshot>>,
    /// Whether the site folder, nothing or an application is served.
    pub gate: Gate,
    pub visitors: VisitorKeys,
    pub budget: ConnectionBudget,
}

pub type BindResult = std::result::Result<SocketAddr, String>;

pub async fn serve(
    role: ListenerRole,
    acceptor: Option<TlsAcceptor>,
    context: ListenerContext,
    ready: impl FnOnce(BindResult),
) -> ServiceOutcome {
    let grace = Duration::from_secs(context.config.server.shutdown_grace_secs);
    context.state.set_listener(role, ListenerStatus::Starting);
    let (listener, address) = match bind(role, &context.config) {
        Ok(bound) => bound,
        Err(error) => return bind_failed(role, &context.state, ready, &error),
    };
    context
        .state
        .set_listener(role, ListenerStatus::Listening(address));
    ready(Ok(address));
    log::info!("{} listener ready", role.label());

    let handler = handler_settings(role, &context);
    let mut connections = JoinSet::new();
    let connection_shutdown = context.shutdown.clone();
    let mut accepting_shutdown = context.shutdown.clone();
    let started = match accept_connections(
        &listener,
        role,
        &mut connections,
        &mut accepting_shutdown,
        |stream, peer, tasks| {
            spawn_connection(
                stream,
                peer,
                handler.clone(),
                acceptor.clone(),
                &context,
                connection_shutdown.clone(),
                tasks,
            );
        },
    )
    .await
    {
        Ok(started) => started,
        Err(error) => {
            drop(listener);
            let message = format!("{} accept failed: {error}", role.label());
            context
                .state
                .set_listener(role, ListenerStatus::Failed(message.clone()));
            return ServiceOutcome::Failed(message);
        }
    };
    drop(listener);
    finish_listener(
        role,
        &context.state,
        &mut connections,
        deadline(started, grace),
    )
    .await
}

/// Lets plugins forward visitors to the public site. The connections count
/// against the shared limit, and not against any address.
pub fn site_ingress(context: &ListenerContext) -> SiteIngress {
    let handler = handler_settings(ListenerRole::Http, context);
    let semaphore = Arc::clone(&context.budget.semaphore);
    let (metrics, shutdown) = (Arc::clone(&context.metrics), context.shutdown.clone());
    Arc::new(move || {
        let permit = Arc::clone(&semaphore).try_acquire_owned().ok()?;
        let (handler, metrics, shutdown) =
            (handler.clone(), Arc::clone(&metrics), shutdown.clone());
        Some(Box::new(move |stream| {
            Box::pin(async move {
                let _permit = permit;
                if handler::handle(stream, handler, metrics, shutdown)
                    .await
                    .is_err()
                {
                    log::debug!("Request handling failed");
                }
            })
        }))
    })
}

fn handler_settings(role: ListenerRole, context: &ListenerContext) -> handler::HandlerConfig {
    let config = &context.config;
    handler::HandlerConfig {
        site_watch: context.site_watch.clone(),
        mode: context.gate.subscribe(),
        // Replaced for a visitor whose address is known.
        visitor: context.visitors.key(None).into(),
        index_file: Arc::from(config.site.index_file.as_str()),
        flags: handler::FeatureFlags {
            is_https: role == ListenerRole::Https,
            dir_listing: config.site.enable_directory_listing,
            expose_dotfiles: config.site.expose_dotfiles,
            spa_routing: config.site.spa_routing,
        },
        state: context.state.clone(),
        readiness: handler::ReadinessConfig {
            data_dir: Arc::from(context.data_dir.as_path()),
            log_dir: config
                .logging
                .enabled
                .then(|| Arc::from(layout::log_dir(&context.data_dir, config))),
        },
        csp: Arc::from(config.server.csp_level.as_header_value()),
        redirects: Arc::new(config.redirects.clone()),
        response_idle: Duration::from_secs(config.server.response_idle_secs),
    }
}

fn spawn_connection(
    stream: TcpStream,
    peer: SocketAddr,
    mut settings: handler::HandlerConfig,
    acceptor: Option<TlsAcceptor>,
    context: &ListenerContext,
    mut shutdown: Shutdown,
    connections: &mut JoinSet<()>,
) {
    let max_per_ip = context.config.server.max_connections_per_ip;
    let admission = match admit_connection(
        &context.budget.semaphore,
        &context.budget.per_ip_map,
        peer.ip(),
        max_per_ip,
    ) {
        Ok(admission) => admission,
        Err(AdmissionRejection::PerIpLimit { limit }) => {
            log::warn!("Per-IP limit ({limit}) reached; dropping connection");
            return;
        }
        Err(AdmissionRejection::GlobalLimit) => {
            log::warn!("Connection limit reached; dropping connection");
            return;
        }
    };
    settings.visitor = context.visitors.key(Some(peer.ip())).into();
    let metrics = Arc::clone(&context.metrics);
    connections.spawn(async move {
        let _admission = admission;
        let result = if let Some(acceptor) = acceptor {
            let handshake = tokio::time::timeout(TLS_HANDSHAKE_TIMEOUT, acceptor.accept(stream));
            let stream = tokio::select! {
                biased;
                _ = shutdown.wait() => return,
                result = handshake => match result {
                    Ok(Ok(stream)) => stream,
                    Ok(Err(_)) => {
                        log::debug!("TLS handshake failed");
                        return;
                    }
                    Err(_) => {
                        log::debug!("TLS handshake timed out");
                        return;
                    }
                }
            };
            handler::handle(stream, settings, metrics, shutdown).await
        } else {
            handler::handle(stream, settings, metrics, shutdown).await
        };
        if result.is_err() {
            log::debug!("Request handling failed");
        }
    });
}

pub(super) fn bind(role: ListenerRole, config: &Config) -> Result<(TcpListener, SocketAddr)> {
    let plan = ListenerPlan::for_role(role, config);
    // A bind is a few immediate system calls, so it needs no blocking thread.
    let listener = plan.bind()?;
    listener.set_nonblocking(true)?;
    let listener = TcpListener::from_std(listener)?;
    let address = listener.local_addr()?;
    if plan.has_fallback() && address != plan.requested {
        log::warn!(
            "Configured port {} was in use; bound to {} instead.",
            plan.requested.port(),
            address.port()
        );
    }
    Ok((listener, address))
}

pub(super) fn bind_failed(
    role: ListenerRole,
    state: &RuntimeState,
    ready: impl FnOnce(BindResult),
    error: &AppError,
) -> ServiceOutcome {
    let message = error.to_string();
    state.set_listener(role, ListenerStatus::Failed(message.clone()));
    ready(Err(message.clone()));
    ServiceOutcome::Failed(message)
}

pub(super) async fn accept_connections(
    listener: &TcpListener,
    role: ListenerRole,
    tasks: &mut JoinSet<()>,
    shutdown: &mut Shutdown,
    mut spawn: impl FnMut(TcpStream, SocketAddr, &mut JoinSet<()>),
) -> std::io::Result<Instant> {
    let mut backoff_ms = 1u64;
    loop {
        tokio::select! {
            biased;
            started = shutdown.wait() => return Ok(started),
            Some(result) = tasks.join_next(), if !tasks.is_empty() => {
                if result.is_err() {
                    log::warn!("{} connection task failed", role.label());
                }
            }
            result = listener.accept() => match result {
                Ok((stream, peer)) => {
                    backoff_ms = 1;
                    if stream.set_nodelay(true).is_err() {
                        log::debug!("Could not enable TCP_NODELAY");
                    }
                    spawn(stream, peer, tasks);
                }
                Err(error) => {
                    use std::io::ErrorKind::{InvalidInput, NotConnected, PermissionDenied, Unsupported};
                    if matches!(error.kind(), InvalidInput | NotConnected | PermissionDenied | Unsupported) {
                        return Err(error);
                    }
                    if is_fd_exhaustion(&error) {
                        log::error!("{} accept error: file-descriptor limit reached: {error}", role.label());
                    } else {
                        log::debug!("{} transient accept error: {error}", role.label());
                    }
                    tokio::select! {
                        started = shutdown.wait() => return Ok(started),
                        () = tokio::time::sleep(Duration::from_millis(backoff_ms)) => {}
                    }
                    backoff_ms = backoff_ms.saturating_mul(2).min(1_000);
                }
            }
        }
    }
}

pub(super) async fn finish_listener(
    role: ListenerRole,
    state: &RuntimeState,
    tasks: &mut JoinSet<()>,
    deadline: Instant,
) -> ServiceOutcome {
    state.set_listener(role, ListenerStatus::Draining);
    log::info!("{} listener draining", role.label());
    let outcome = drain_tasks(tasks, deadline, role.label()).await;
    let status = match &outcome {
        ServiceOutcome::Drained | ServiceOutcome::Aborted => ListenerStatus::Stopped,
        ServiceOutcome::Failed(message) => ListenerStatus::Failed(message.clone()),
    };
    state.set_listener(role, status);
    outcome
}
/// Return `true` when `e` represents file-descriptor exhaustion.
///
/// On Unix this matches `EMFILE` (24, per-process FD limit) and `ENFILE`
/// (23, system-wide FD limit), both specified by POSIX and identical on
/// Linux, macOS, FreeBSD, and other POSIX-conformant systems.
///
/// On Windows this matches `WSAEMFILE` (10024), the Winsock equivalent of
/// `EMFILE` — it fires when the per-process socket descriptor table is full.
///
/// On all other targets the function always returns `false`.
fn is_fd_exhaustion(e: &std::io::Error) -> bool {
    #[cfg(unix)]
    {
        // EMFILE (24): too many open files for the process.
        // ENFILE (23): too many open files system-wide.
        matches!(e.raw_os_error(), Some(libc::EMFILE | libc::ENFILE))
    }
    #[cfg(windows)]
    {
        // WSAEMFILE (10024): per-process socket handle limit reached.
        // This is the Windows Sockets equivalent of POSIX EMFILE and fires
        // when the process has exhausted its socket descriptor table.
        matches!(e.raw_os_error(), Some(10_024))
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = e;
        false
    }
}
