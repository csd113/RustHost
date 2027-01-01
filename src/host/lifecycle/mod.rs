//! Startup, supervision and shutdown.
//!
//! [`run`] resolves what to serve and hands one `Launch` to
//! `instance::serve_until`, which owns every service it starts and stops
//! them all on every way out: a signal, a quit key, or a failure at any stage.

mod first_run;
mod headless;
mod instance;
mod reload;
#[deny(clippy::let_underscore_must_use)]
mod services;
mod signals;

use std::{
    io::Write as _,
    net::{IpAddr, Ipv4Addr},
    num::NonZeroU16,
    path::{Path, PathBuf},
    sync::Arc,
};

use crate::{
    AppError, Result,
    host::config::{self, Config, loader::Origins},
    platform::{
        logging,
        storage::{
            instance_lock::{self, InstanceLock},
            layout, managed,
        },
    },
    plugins::integrations::{backup, tor},
};

pub use first_run::{PLACEHOLDER_HTML, resolve_config_paths};
use instance::Launch;
use signals::Signals;

/// Startup choices made on the command line.
#[derive(Debug, Default)]
pub struct CliArgs {
    /// Explicit path to `settings.toml`; defaults to the one in the data directory.
    pub config_path: Option<PathBuf>,
    /// Explicit data directory; defaults to `<exe-dir>/rusthost-data/`.
    pub data_dir: Option<PathBuf>,
    /// Serve this directory directly, without a settings file.
    pub serve_dir: Option<PathBuf>,
    /// Port for `serve_dir`.
    pub serve_port: u16,
    /// Never start the interactive console.
    pub headless: bool,
}

/// Run the server until it is asked to stop.
///
/// # Errors
/// Returns an error if startup fails or a required listener stops.
pub async fn run(args: CliArgs) -> Result<()> {
    // Register first: a signal during setup must reach the graceful path.
    let signals = Signals::register()?;
    // The lock is held until everything has stopped. `--serve` has no plugins
    // or settings to protect.
    let (launch, _lock) = if let Some(dir) = &args.serve_dir {
        (one_shot_launch(dir, &args)?, None)
    } else {
        let (launch, lock) = managed_launch(&args).await?;
        (launch, Some(lock))
    };
    logging::init(&launch.config.logging, &launch.data_dir)?;
    let Signals { stop, reload } = signals;
    instance::serve_until(launch, stop, reload).await
}

async fn managed_launch(args: &CliArgs) -> Result<(Launch, InstanceLock)> {
    let (data_dir, settings_path) = resolve_config_paths(args);
    let exists = settings_path.try_exists().map_err(|error| {
        AppError::ConfigLoad(format!(
            "Cannot inspect {}: {error}",
            settings_path.display()
        ))
    })?;
    // Refuse overlaps before even the instance lock or placeholder can be written.
    let initial = if exists {
        config::loader::load(&settings_path)?
    } else {
        Config::default()
    };
    managed::site(&data_dir, &initial, &settings_path)?;
    let setup = (!exists)
        .then(|| first_run::detect_install_kind(&data_dir))
        .transpose()?;
    let lock = instance_lock::acquire(&data_dir)?.ok_or_else(|| {
        AppError::ConfigLoad(format!(
            "RustHost is already running with the data directory {}",
            data_dir.display()
        ))
    })?;
    let recovered = backup::recover(&data_dir, &settings_path, initial)
        .await
        .map_err(|error| {
            AppError::ConfigLoad(format!("Restore recovery failed: {}", error.message))
        })?;
    if recovered {
        let _ = writeln!(
            std::io::stderr(),
            "Restore exchange settled. Checking site activation."
        );
    }
    let has_tor = tor::is_known(&data_dir);
    if let Some(kind) = setup
        && !settings_path.try_exists()?
    {
        first_run::set_up(&data_dir, &settings_path, args.headless, kind)?;
    }
    let (mut config, mut origins) = config::loader::load_with_origins(&settings_path)?;
    managed::site(&data_dir, &config, &settings_path)?;
    if args.headless {
        config.console.interactive = false;
        origins.set_by_command_line("console.interactive");
    }
    let launch = Launch {
        config: Arc::new(config),
        data_dir,
        settings_path: Some(settings_path),
        origins,
        offer_tor: !exists && !has_tor,
    };
    Ok((launch, lock))
}

/// Build the in-memory configuration for `--serve`. Everything not set here is
/// [`Config::default`], so the two modes cannot drift apart.
fn one_shot_launch(dir: &Path, args: &CliArgs) -> Result<Launch> {
    warn_ignored_flags(args);
    let (data_dir, site_dir) = one_shot_paths(dir)?;
    let mut config = Config::default();
    config.server.port = NonZeroU16::new(args.serve_port).unwrap_or(NonZeroU16::MIN);
    config.server.bind = IpAddr::V4(Ipv4Addr::LOCALHOST);
    config.site.directory = site_dir;
    config.site.enable_directory_listing = true;
    config.logging.enabled = false;
    config.admin.enabled = false;
    config.console.interactive = !args.headless;
    Ok(Launch {
        config: Arc::new(config),
        data_dir,
        settings_path: None,
        origins: Origins::default(),
        offer_tor: false,
    })
}

/// Logging is off in this mode, so say it on standard error. Only flag names are
/// printed: the values are private paths.
fn warn_ignored_flags(args: &CliArgs) {
    for (flag, given) in [
        ("--config", args.config_path.is_some()),
        ("--data-dir", args.data_dir.is_some()),
    ] {
        if given {
            let _ = writeln!(
                std::io::stderr(),
                "Warning: {flag} is ignored with --serve, which uses no settings file."
            );
        }
    }
}

/// Resolve before creating runtime files, and never substitute the parent for
/// a leaf that cannot be represented by the string-valued site configuration.
fn one_shot_paths(dir: &Path) -> Result<(PathBuf, String)> {
    let canonical_dir = dir.canonicalize().map_err(|e| {
        AppError::ConfigLoad(format!(
            "Cannot resolve site directory {}: {e}",
            dir.display()
        ))
    })?;
    if !canonical_dir.is_dir() {
        return Err(AppError::ConfigLoad(format!(
            "Site path {} is not a directory",
            dir.display()
        )));
    }
    // Standalone serving has no plugin manager. Never point it at a
    // recognized instance's private archives, including through a link.
    for data in canonical_dir.ancestors() {
        if (data == canonical_dir || canonical_dir.starts_with(data.join("backups")))
            && layout::instance_lock(data).try_exists()?
        {
            return Err(AppError::ConfigLoad("Backup folders are private".into()));
        }
    }
    let site_dir = match canonical_dir.file_name() {
        Some(name) => name
            .to_str()
            .ok_or_else(|| {
                AppError::ConfigLoad("The resolved site directory name must be valid UTF-8".into())
            })?
            .to_owned(),
        None => ".".to_owned(),
    };
    let data_dir = canonical_dir
        .parent()
        .map_or_else(|| canonical_dir.clone(), Path::to_path_buf);
    Ok((data_dir, site_dir))
}
