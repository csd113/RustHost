//! Preflight checks from the command line, and the same checks while running.
//!
//! Doctor creates nothing.

use std::{
    collections::HashMap,
    net::{SocketAddr, TcpListener},
    path::Path,
};

use super::{
    network::push_certificate,
    report::{DoctorReport, Section},
};
use crate::{
    AppError,
    admin::policy::Entrance,
    host::{
        config::{self, Config},
        runtime::status::{ListenerStatus, RuntimeStatus},
    },
    platform::storage::{layout, managed},
    server::{
        plan::ListenerPlan,
        site::{
            FaviconConfig, configured_error_pages, error_page,
            favicon::{FaviconKind, FaviconResolution},
        },
        tls::CertificateSource,
    },
};

/// Check a settings file and data directory without starting anything.
#[must_use]
pub fn run_offline(data_dir: &Path, settings_path: &Path) -> DoctorReport {
    let mut section = Section::new("Config");
    let config = check_config(&mut section, settings_path).and_then(|config| {
        match managed::site(data_dir, &config, settings_path) {
            Ok(_) => Some(config),
            Err(error) => {
                section.fail(error.to_string());
                None
            }
        }
    });
    let mut sections = vec![section];
    let Some(config) = config else {
        for name in ["Paths", "Network", "TLS", "Favicon", "Logs"] {
            let mut section = Section::new(name);
            section.not_run("settings.toml must load before these checks run");
            sections.push(section);
        }
        return DoctorReport::new(data_dir, Some(settings_path), sections);
    };
    sections.extend(common_sections(&config, None, data_dir));
    DoctorReport::new(data_dir, Some(settings_path), sections)
}

/// What a running instance knows about its own listeners.
#[derive(Clone, Copy)]
pub struct Live<'a> {
    pub status: &'a RuntimeStatus,
    /// `None` if this instance has no administration page.
    pub admin: Option<&'a ListenerStatus>,
}

/// Check the running configuration.
pub fn run_live(
    config: &Config,
    live: Live<'_>,
    data_dir: &Path,
    settings_path: Option<&Path>,
) -> DoctorReport {
    let mut section = Section::new("Config");
    if let Some(path) = settings_path
        && let Err(error) = managed::site(data_dir, config, path)
    {
        section.fail(error.to_string());
        return DoctorReport::new(data_dir, settings_path, vec![section]);
    }
    section.pass(settings_path.map_or_else(
        || "in-memory one-shot configuration is active".to_owned(),
        |path| format!("settings.toml was loaded from {}", path.display()),
    ));
    let mut sections = vec![section];
    sections.extend(common_sections(config, Some(live), data_dir));
    DoctorReport::new(data_dir, settings_path, sections)
}

fn common_sections(config: &Config, live: Option<Live<'_>>, data_dir: &Path) -> [Section; 5] {
    [
        check_paths(config, data_dir),
        check_network(config, live),
        check_tls(config, data_dir),
        check_favicon(config, data_dir),
        check_logs(config, data_dir),
    ]
}

fn check_config(section: &mut Section, settings_path: &Path) -> Option<Config> {
    if !settings_path.exists() {
        section.fail(format!(
            "settings.toml not found at {}",
            settings_path.display()
        ));
        return None;
    }
    section.pass("settings.toml found");
    match config::loader::load(settings_path) {
        Ok(config) => {
            section.pass("settings.toml parsed and its values are valid");
            Some(config)
        }
        Err(AppError::ConfigValidation(errors)) => {
            for error in errors {
                section.fail(error);
            }
            None
        }
        Err(error) => {
            section.fail(error.to_string());
            None
        }
    }
}

/// Who is responsible for a directory existing.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Owner {
    Operator,
    /// Startup creates it, so its absence before a first start is normal.
    RustHost,
}

fn check_paths(config: &Config, data_dir: &Path) -> Section {
    let mut section = Section::new("Paths");
    check_directory(&mut section, "data directory", data_dir, Owner::Operator);
    check_directory(
        &mut section,
        "runtime directory",
        &layout::runtime_root(data_dir),
        Owner::RustHost,
    );
    let site_root = layout::site_root(data_dir, config);
    let canonical = match (site_root.canonicalize(), data_dir.canonicalize()) {
        (Ok(site), Ok(_)) if !site.is_dir() => {
            section.fail(format!(
                "site directory is not a directory: {}",
                site_root.display()
            ));
            return section;
        }
        (Ok(site), Ok(data)) if site.starts_with(&data) => {
            section.pass("site directory exists inside the data directory");
            site
        }
        (Ok(site), Ok(_)) => {
            section.warn(format!(
                "site directory is a link to {}, outside the data directory",
                site.display()
            ));
            site
        }
        (Err(error), _) | (_, Err(error)) => {
            section.fail(format!(
                "site directory is not usable at {}: {error}",
                site_root.display()
            ));
            return section;
        }
    };
    for (setting, page, status) in configured_error_pages(&config.site) {
        let Some(page) = page else { continue };
        match error_page::load(&canonical, page, status) {
            Ok(_) => section.pass(format!("{setting} page {page} can be served")),
            Err(problem) => section.fail(format!(
                "{setting} page {page} cannot be used, so startup would stop: {problem}"
            )),
        }
    }
    section
}

fn check_network(config: &Config, live: Option<Live<'_>>) -> Section {
    let mut section = Section::new("Network");
    let plans = ListenerPlan::for_config(config);
    let mut claimed = HashMap::new();
    for plan in &plans {
        let label = plan.role.label();
        if let Some(other) = claimed.insert(plan.requested, label) {
            section.fail(format!(
                "{label} and {other} are both configured for {}",
                plan.requested
            ));
        } else if let Some(live) = live {
            report_listener(&mut section, plan, live.status.listener(plan.role));
        } else {
            probe_plan(&mut section, plan);
        }
    }
    match live {
        _ if !config.admin.enabled => {}
        Some(live) => report_admin(&mut section, live.admin),
        None => check_admin(&mut section, config, &claimed),
    }
    section
}

const ADMIN: &str = "Administration page";

/// A connection would prove only that some program answers at the address.
fn report_admin(section: &mut Section, listener: Option<&ListenerStatus>) {
    match listener {
        Some(ListenerStatus::Listening(bound)) => {
            section.pass(format!("{ADMIN} is listening on {bound}"));
        }
        Some(ListenerStatus::Failed(reason)) => {
            section.warn(format!("{ADMIN} is not available: {reason}"));
        }
        Some(
            ListenerStatus::Inactive
            | ListenerStatus::Starting
            | ListenerStatus::Draining
            | ListenerStatus::Stopped,
        ) => section.warn(format!("{ADMIN} is not listening")),
        None => section.not_run(format!("{ADMIN} is not part of this instance")),
    }
}

fn check_admin(section: &mut Section, config: &Config, claimed: &HashMap<SocketAddr, &str>) {
    let label = ADMIN;
    let address = match Entrance::new(config) {
        Ok(entrance) => entrance.address,
        Err(problem) => {
            section.warn(format!("{label} stays off: {problem}"));
            return;
        }
    };
    if let Some(other) = claimed.get(&address) {
        section.warn(format!(
            "{label} stays off: {other} is configured for {address} as well"
        ));
    } else {
        match TcpListener::bind(address) {
            Ok(_) => section.pass(format!("{label} address {address} is available")),
            Err(error) => section.warn(format!("{label} cannot use {address}: {error}")),
        }
    }
}

fn report_listener(section: &mut Section, plan: &ListenerPlan, listener: &ListenerStatus) {
    let label = plan.role.label();
    match listener {
        ListenerStatus::Listening(bound) if *bound == plan.requested => {
            section.pass(format!("{label} is listening on {bound}"));
        }
        ListenerStatus::Listening(bound) => section.warn(format!(
            "{label} is listening on {bound} because {} was in use",
            plan.requested
        )),
        ListenerStatus::Failed(reason) => section.fail(format!("{label} failed: {reason}")),
        ListenerStatus::Inactive
        | ListenerStatus::Starting
        | ListenerStatus::Draining
        | ListenerStatus::Stopped => section.warn(format!("{label} is not listening")),
    }
}

/// Bind and release at once. Another program can still take the port before
/// startup, so this reports availability now and claims nothing.
fn probe_plan(section: &mut Section, plan: &ListenerPlan) {
    let label = plan.role.label();
    match plan.bind().and_then(|listener| Ok(listener.local_addr()?)) {
        Ok(address) if address == plan.requested => {
            section.pass(format!("{label} address {address} is available"));
        }
        Ok(address) => section.warn(format!(
            "{label} address {} is in use; startup would fall back to {address}",
            plan.requested
        )),
        Err(error) => section.fail(error.to_string()),
    }
}

fn check_tls(config: &Config, data_dir: &Path) -> Section {
    let mut section = Section::new("TLS");
    push_certificate(&mut section, config, data_dir);
    match CertificateSource::select(&config.tls) {
        Some(CertificateSource::SelfSigned) => check_directory(
            &mut section,
            "self-signed TLS directory",
            &layout::dev_tls(data_dir),
            Owner::RustHost,
        ),
        Some(CertificateSource::Manual(_)) | None => {}
    }
    section
}

fn check_favicon(config: &Config, data_dir: &Path) -> Section {
    let mut section = Section::new("Favicon");
    let name = Path::new(&config.site.favicon);
    let (Some(kind), Ok(site_root)) = (
        FaviconKind::from_extension(name),
        layout::site_root(data_dir, config).canonicalize(),
    ) else {
        section.not_run("the site directory must exist before the favicon is checked");
        return section;
    };
    let favicon = FaviconConfig {
        path: site_root.join(name),
        site_root: site_root.into(),
    };
    let (route, name) = (kind.route(), name.display());
    match favicon.resolve(kind) {
        FaviconResolution::File(path) => match std::fs::File::open(path) {
            Ok(_) => section.pass(format!("{name} is readable and served at {route}")),
            Err(error) => section.fail(format!("{name} cannot be read: {error}")),
        },
        FaviconResolution::NotFound => {
            section.warn(format!("{name} does not exist, so {route} answers 404"));
        }
        FaviconResolution::Forbidden => section.fail(format!(
            "{name} is not a readable icon file inside the site directory, so {route} answers 403"
        )),
    }
    section
}

fn check_logs(config: &Config, data_dir: &Path) -> Section {
    let mut section = Section::new("Logs");
    let logs = layout::log_dir(data_dir, config);
    if config.logging.enabled {
        check_directory(&mut section, "log directory", &logs, Owner::RustHost);
    } else {
        section.not_run("logging is disabled in settings");
    }
    section
}

fn check_directory(section: &mut Section, label: &str, path: &Path, owner: Owner) {
    match std::fs::metadata(path) {
        Ok(metadata) if !metadata.is_dir() => {
            section.fail(format!("{label} is not a directory: {}", path.display()));
        }
        Ok(metadata) if metadata.permissions().readonly() => {
            section.fail(format!("{label} is read-only: {}", path.display()));
        }
        Ok(_) => section.pass(format!("{label} exists")),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound && owner == Owner::RustHost => {
            check_creatable(section, label, path);
        }
        Err(error) => section.fail(format!(
            "{label} is not usable at {}: {error}",
            path.display()
        )),
    }
}

/// A missing private directory is fine unless something visibly blocks it.
fn check_creatable(section: &mut Section, label: &str, path: &Path) {
    let parent = path
        .ancestors()
        .skip(1)
        .find_map(|parent| parent.metadata().ok().map(|metadata| (parent, metadata)));
    match parent {
        Some((parent, metadata)) if !metadata.is_dir() || metadata.permissions().readonly() => {
            section.fail(format!(
                "{label} cannot be created because {} is not a writable directory",
                parent.display()
            ));
        }
        _ => section.not_run(format!(
            "{label} does not exist yet; RustHost creates it when it starts"
        )),
    }
}

#[cfg(test)]
#[path = "../../tests/unit/diagnostics/doctor.rs"]
mod tests;
