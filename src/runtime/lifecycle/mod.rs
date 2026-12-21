//! # Lifecycle
//! Two paths:
//! 1. **First run** — creates the directory tree, writes defaults, prints a
//!    "fresh install" notice, then continues directly into the normal run.
//! 2. **Normal run** — loads config, starts every subsystem, enters the
//!    event dispatch loop, then shuts down gracefully.
//!
//! ## CLI override support
//!
//! [`CliArgs`] carries optional path overrides from `--config` and `--data-dir`.
//! When absent the original defaults (relative to `current_exe()`) are used,
//! preserving backward compatibility for zero-argument invocations.

#[deny(clippy::let_underscore_must_use)]
mod services;
mod setup;
mod signals;

use std::{
    io::Write as _,
    path::{Path, PathBuf},
    sync::Arc,
};

use tokio::sync::{RwLock, mpsc, watch};

use crate::{
    Result,
    config::{self, Config},
    console::{self, actions},
    logging,
    path_display::display_path,
    runtime::{
        service_status::{RuntimeState, TorPhase},
        shutdown::Shutdown,
        site_reload,
        state::{AppState, Metrics, SharedMetrics},
    },
    server::{
        self,
        listeners::{ConnectionBudget, ListenerContext},
    },
};
use services::{Services, maybe_open_browser};
use setup::{detect_install_kind, ensure_data_directories, first_run_setup};
use signals::{make_sighup_signal, shutdown_requested};

// ─── Public types ─────────────────────────────────────────────────────────────

/// CLI-supplied path overrides.  Both fields default to `None`, which causes
/// [`run`] to fall back to the standard paths relative to `current_exe()`.
#[derive(Debug, Default)]
pub struct CliArgs {
    /// Explicit path to `settings.toml`; overrides the default derived from
    /// `data_dir`.
    pub config_path: Option<PathBuf>,
    /// Explicit data-directory root; overrides `<exe-dir>/rusthost-data/`.
    pub data_dir: Option<PathBuf>,
    /// When `Some`, skip first-run setup and serve this directory directly.
    /// One-shot `--serve <dir>` mode.
    pub serve_dir: Option<PathBuf>,
    /// Port to use in `--serve` mode.  Ignored when `serve_dir` is `None`.
    pub serve_port: u16,
    /// Disable Tor in `--serve` mode.
    pub no_tor: bool,
    /// Disable the interactive console (useful for headless / CI use).
    pub headless: bool,
}

pub use setup::resolve_config_paths;

// ─── Entry point ─────────────────────────────────────────────────────────────

/// Entry point for the `rusthost-cli` binary.
///
/// Computes the data-directory and settings path (honouring any overrides in
/// `args`), then either performs first-run setup or starts the full server.
///
/// # Errors
///
/// Returns an [`crate::AppError`] if the config cannot be loaded, logging cannot be
/// initialised, or any other fatal startup condition occurs.
/// Path overrides are supplied via [`CliArgs`].
pub async fn run(args: CliArgs) -> Result<()> {
    // If --serve <dir> was passed, bypass settings.toml entirely and spin up a
    // minimal server pointed at the given directory.
    if let Some(dir) = args.serve_dir {
        return one_shot_serve(dir, args.serve_port, !args.no_tor, args.headless).await;
    }

    // data_dir is computed exactly once and threaded everywhere. A CLI
    // override takes precedence; the default is relative to current_exe().
    let (data_dir, settings_path) = resolve_config_paths(&args);

    if !settings_path.try_exists().map_err(|error| {
        crate::AppError::ConfigLoad(format!(
            "Cannot inspect {}: {error}",
            settings_path.display()
        ))
    })? {
        let install_kind = detect_install_kind(&data_dir);
        first_run_setup(&data_dir, &settings_path, install_kind, args.headless)?;
    }
    normal_run(data_dir, &settings_path, args.headless).await?;
    Ok(())
}

/// Serve `dir` directly with minimal configuration — no `settings.toml` needed.
///
/// Builds a `Config` in memory with sensible defaults, skips first-run setup,
/// and calls [`normal_run`].
async fn one_shot_serve(dir: PathBuf, port: u16, tor_enabled: bool, headless: bool) -> Result<()> {
    use std::num::NonZeroU16;

    let (data_dir, site_dir) = one_shot_paths(&dir)?;

    // Start from the standard defaults and change only what `--serve` needs, so
    // this path cannot silently drift from `Config::default()`.
    let mut config = Config::default();
    config.server.port = NonZeroU16::new(port).unwrap_or(NonZeroU16::MIN);
    config.server.bind = std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST);
    config.site.directory = site_dir;
    config.site.enable_directory_listing = true;
    config.tor.enabled = tor_enabled;
    config.tor.shutdown_grace_secs = 30;
    config.logging.enabled = false;
    config.console.interactive = !headless;

    normal_run_with_config(data_dir, None, Arc::new(config)).await
}

/// Resolve before creating runtime files, and never substitute the parent for
/// a leaf that cannot be represented by the string-valued site configuration.
fn one_shot_paths(dir: &Path) -> Result<(PathBuf, String)> {
    let canonical_dir = dir.canonicalize().map_err(|e| {
        crate::AppError::ConfigLoad(format!(
            "Cannot resolve site directory {}: {e}",
            dir.display()
        ))
    })?;
    if !canonical_dir.is_dir() {
        return Err(crate::AppError::ConfigLoad(format!(
            "Site path {} is not a directory",
            dir.display()
        )));
    }
    let site_dir = match canonical_dir.file_name() {
        Some(name) => name
            .to_str()
            .ok_or_else(|| {
                crate::AppError::ConfigLoad(
                    "The resolved site directory name must be valid UTF-8".into(),
                )
            })?
            .to_owned(),
        None => ".".to_owned(),
    };
    let data_dir = canonical_dir
        .parent()
        .map_or_else(|| canonical_dir.clone(), Path::to_path_buf);
    Ok((data_dir, site_dir))
}

// ─── Normal Run ──────────────────────────────────────────────────────────────

async fn normal_run(data_dir: PathBuf, settings_path: &Path, headless: bool) -> Result<()> {
    let mut config = config::loader::load(settings_path)?;
    let mode = managed_runner_mode(headless, &config);
    apply_managed_runtime_mode(&mut config, mode);
    let config = Arc::new(config);
    normal_run_with_config(data_dir, Some(settings_path.to_path_buf()), config).await
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ManagedRunnerMode {
    Interactive,
    Headless,
}

const fn managed_runner_mode(headless: bool, config: &Config) -> ManagedRunnerMode {
    if headless || !config.console.interactive {
        ManagedRunnerMode::Headless
    } else {
        ManagedRunnerMode::Interactive
    }
}

const fn apply_managed_runtime_mode(config: &mut Config, mode: ManagedRunnerMode) {
    config.console.interactive = matches!(mode, ManagedRunnerMode::Interactive);
}

// ─── Extracted helpers for normal_run_with_config ─────────────────────────────

// ─── Core startup ─────────────────────────────────────────────────────────────

/// Core server startup given an already-built `Config`.
///
/// Shared by the standard settings.toml path and the `--serve` one-shot mode.
async fn normal_run_with_config(
    data_dir: PathBuf,
    settings_path: Option<PathBuf>,
    config: Arc<Config>,
) -> Result<()> {
    ensure_data_directories(&data_dir)?;
    logging::init(&config.logging, &data_dir)?;
    log::info!("RustHost starting — version {}", env!("CARGO_PKG_VERSION"));
    if config.server.bind.is_unspecified() {
        log::warn!(
            "[server] bind = \"{}\" — server is reachable on all interfaces.",
            config.server.bind
        );
    }

    let (trigger, signal) = watch::channel(false);
    let (context, root_tx) =
        prepare_runtime(config, data_dir, Shutdown::from_receiver(signal)).await?;
    // Every return after starting the access log worker must join it.
    if let Err(error) = logging::init_access_log(&context.config.logging, &context.data_dir) {
        log::warn!("Could not initialise access log: {error}");
    }
    let mut services = Services::default();
    let outcome = run_services(&context, settings_path, root_tx, &mut services).await;
    let shutdown = services.shutdown(&context, &trigger).await;
    outcome.and(shutdown)
}

fn connection_limit(config: &Config) -> Result<usize> {
    usize::try_from(config.server.max_connections).map_err(|error| {
        crate::AppError::ConfigLoad(format!("invalid [server] max_connections: {error}"))
    })
}

async fn prepare_runtime(
    config: Arc<Config>,
    data_dir: PathBuf,
    shutdown: Shutdown,
) -> Result<(ListenerContext, watch::Sender<Arc<server::SiteSnapshot>>)> {
    let snapshot_config = Arc::clone(&config);
    let snapshot_dir = data_dir.clone();
    let site = tokio::task::spawn_blocking(move || {
        server::SiteSnapshot::prepare(&snapshot_config, &snapshot_dir)
    })
    .await
    .map_err(|error| {
        crate::AppError::ConfigLoad(format!("site preparation task failed: {error}"))
    })??;
    let mut state = AppState::new();
    state.site_file_count = site.file_count;
    state.site_total_bytes = site.total_bytes;
    let state = RuntimeState::new(Arc::new(RwLock::new(state)));
    if !config.tor.enabled {
        state.set_tor(TorPhase::Disabled, None).await;
    }
    let (root_tx, site_watch) = watch::channel(site);
    let budget = ConnectionBudget {
        semaphore: Arc::new(tokio::sync::Semaphore::new(connection_limit(&config)?)),
        per_ip_map: Arc::new(dashmap::DashMap::new()),
    };
    Ok((
        ListenerContext {
            config,
            state,
            metrics: Arc::new(Metrics::new()),
            data_dir,
            shutdown,
            site_watch,
            budget,
        },
        root_tx,
    ))
}

async fn run_services(
    context: &ListenerContext,
    settings_path: Option<PathBuf>,
    root_tx: watch::Sender<Arc<server::SiteSnapshot>>,
    services: &mut Services,
) -> Result<()> {
    services.start(context).await?;
    let session = start_console(
        &context.config,
        &context.state,
        &context.metrics,
        context.shutdown.receiver(),
        &context.data_dir,
        &mut services.console_tasks,
    )
    .await?;
    context.state.refresh_readiness(&context.config).await;
    maybe_open_browser(&context.config, &context.state).await;
    tokio::select! {
        result = services.wait_for_failure(&context.state) => result,
        result = event_loop(session, context, settings_path, root_tx) => result,
        () = shutdown_requested() => Ok(()),
    }
}

// ─── Helpers ─────────────────────────────────────────────────────────────────

async fn start_console(
    config: &Arc<Config>,
    state: &RuntimeState,
    metrics: &SharedMetrics,
    shutdown: watch::Receiver<bool>,
    data_dir: &Path,
    tasks: &mut tokio::task::JoinSet<()>,
) -> Result<Option<(mpsc::Receiver<actions::KeyEvent>, Arc<tokio::sync::Notify>)>> {
    if config.console.interactive {
        let session = console::start_managed(
            Arc::clone(config),
            state.clone(),
            Arc::clone(metrics),
            shutdown,
            data_dir.to_path_buf(),
            tasks,
        )?;
        Ok(Some(session))
    } else {
        let (role, http, https, tor_ingress) = {
            let snapshot = state.status().await;
            (
                snapshot.public_http_role,
                snapshot.public_http.bound_addr(),
                snapshot.https.bound_addr(),
                snapshot.tor_ingress.bound_addr(),
            )
        };
        let mut stdout = std::io::stdout();
        let _ = writeln!(stdout, "RustHost running");
        if let Some(address) = http {
            let _ = writeln!(stdout, " {} : http://{address}", role.label());
        }
        if let Some(address) = https {
            let _ = writeln!(stdout, " HTTPS: https://{address}");
        }
        if let Some(address) = tor_ingress {
            let _ = writeln!(stdout, " Tor ingress : http://{address}");
        }
        let _ = writeln!(
            stdout,
            " Site : {}",
            display_path(&data_dir.join(&config.site.directory))
        );
        let _ = writeln!(
            stdout,
            " Tor  : {}",
            if config.tor.enabled {
                "enabled"
            } else {
                "disabled"
            }
        );
        Ok(None)
    }
}

async fn event_loop(
    session: Option<(mpsc::Receiver<actions::KeyEvent>, Arc<tokio::sync::Notify>)>,
    context: &ListenerContext,
    settings_path: Option<PathBuf>,
    root_tx: watch::Sender<Arc<server::SiteSnapshot>>,
) -> Result<()> {
    // 2.8 — mutable so we can set to None when the channel closes.
    let (mut key_rx, render_notify) = match session {
        Some((rx, notify)) => (Some(rx), Some(notify)),
        None => (None, None),
    };

    #[cfg(unix)]
    let mut sighup = make_sighup_signal();
    #[cfg(not(unix))]
    let sighup = make_sighup_signal();

    let mut site_rescan = (context.config.site.rescan_interval_secs != 0).then(|| {
        let period =
            std::time::Duration::from_secs(u64::from(context.config.site.rescan_interval_secs));
        tokio::time::interval_at(tokio::time::Instant::now() + period, period)
    });

    loop {
        // Build a future that yields the next key, or pends forever once the
        // channel closes (avoids repeated None-match after input task death).
        let key_fut = async {
            if let Some(rx) = key_rx.as_mut() {
                rx.recv().await
            } else {
                std::future::pending::<Option<actions::KeyEvent>>().await
            }
        };
        let sighup_fut = async {
            #[cfg(unix)]
            {
                if let Some(stream) = sighup.as_mut() {
                    stream.recv().await
                } else {
                    std::future::pending::<Option<()>>().await
                }
            }
            #[cfg(not(unix))]
            {
                let _ = &sighup;
                std::future::pending::<Option<()>>().await
            }
        };

        tokio::select! {
            maybe_key = key_fut => {
                if let Some(key) = maybe_key {
                    let quit = actions::handle_with_runtime(
                        key,
                        &context.config,
                        Arc::clone(&context.state.app),
                        Some(&context.state),
                        context.data_dir.clone(),
                        settings_path.clone(),
                        &root_tx,
                    ).await?;
                    // Repaint immediately so key-driven state changes are
                    // visible without waiting for the next refresh tick.
                    if let Some(notify) = &render_notify {
                        notify.notify_one();
                    }
                    if quit { break; }
                } else {
                    log::warn!(
                        "Console input task exited — keyboard input disabled. \
                         Use Ctrl-C to quit."
                    );
                    key_rx = None;
                }
            }
            () = async {
                if let Some(timer) = &mut site_rescan {
                    timer.tick().await;
                } else {
                    std::future::pending::<()>().await;
                }
            } => {
                site_reload::reload_site(&context.config, Arc::clone(&context.state.app), context.data_dir.clone(), &root_tx).await?;
                if let Some(timer) = &mut site_rescan {
                    timer.reset();
                }
                if let Some(notify) = &render_notify {
                    notify.notify_one();
                }
            }
            maybe_hup = sighup_fut => {
                if maybe_hup.is_some() {
                    log::info!("SIGHUP received — reloading site state.");
                    site_reload::reload_site(&context.config, Arc::clone(&context.state.app), context.data_dir.clone(), &root_tx).await?;
                }
            }
        }
    }
    Ok(())
}
