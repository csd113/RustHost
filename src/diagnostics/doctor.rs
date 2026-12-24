//! Preflight checks from the command line, and the same checks while running.
//!
//! Doctor creates nothing except `doctor.log`, and only inside a log directory
//! that already exists.

use std::{
    collections::HashMap,
    path::{Path, PathBuf},
    time::Duration,
};

use super::{
    network::{probe, push_certificate},
    report::{DoctorReport, Section},
};
use crate::{
    AppError,
    config::{self, Config},
    runtime::status::{ListenerRole, ListenerStatus, RuntimeStatus, TorPhase},
    server::plan::ListenerPlan,
    site::{
        FaviconConfig, configured_error_pages, error_page,
        favicon::{FaviconKind, FaviconResolution},
    },
    storage::layout,
    tls::CertificateSource,
};

const DEEP_CONNECT_TIMEOUT: Duration = Duration::from_millis(750);
const LOGS: &str = "Logs";

/// Check a settings file and data directory without starting anything.
#[must_use]
pub fn run_offline(data_dir: &Path, settings_path: &Path) -> DoctorReport {
    let mut section = Section::new("Config");
    let config = check_config(&mut section, settings_path);
    let mut sections = vec![section];
    let Some(config) = config else {
        for name in ["Paths", "Network", "TLS", "Tor", "Favicon", LOGS] {
            let mut section = Section::new(name);
            section.not_run("settings.toml must load before these checks run");
            sections.push(section);
        }
        return DoctorReport::new(data_dir, Some(settings_path), sections);
    };
    sections.extend(common_sections(&config, None, data_dir));
    finish(&config, data_dir, Some(settings_path), sections)
}

/// Check the running configuration. `deep` adds local connection attempts.
pub fn run_live(
    config: &Config,
    status: &RuntimeStatus,
    data_dir: &Path,
    settings_path: Option<&Path>,
    deep: bool,
) -> DoctorReport {
    let mut section = Section::new("Config");
    section.pass(settings_path.map_or_else(
        || "in-memory one-shot configuration is active".to_owned(),
        |path| format!("settings.toml was loaded from {}", path.display()),
    ));
    let mut sections = vec![section];
    sections.extend(common_sections(config, Some(status), data_dir));
    sections.push(if deep {
        deep_checks(config, status)
    } else {
        let mut section = Section::new("Deep Checks");
        section.not_run("press D to run bounded interactive checks");
        section
    });
    finish(config, data_dir, settings_path, sections)
}

fn finish(
    config: &Config,
    data_dir: &Path,
    settings_path: Option<&Path>,
    sections: Vec<Section>,
) -> DoctorReport {
    let mut report = DoctorReport::new(data_dir, settings_path, sections);
    let logs = layout::log_dir(data_dir, config);
    if logs.is_dir() {
        report.save(&logs.join("doctor.log"), config.logging.enabled, LOGS);
    }
    report
}

fn common_sections(config: &Config, live: Option<&RuntimeStatus>, data_dir: &Path) -> [Section; 6] {
    [
        check_paths(config, data_dir),
        check_network(config, live),
        check_tls(config, data_dir),
        check_tor(config, live, data_dir),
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

fn check_network(config: &Config, live: Option<&RuntimeStatus>) -> Section {
    let mut section = Section::new("Network");
    let plans = ListenerPlan::for_config(config);
    let mut claimed = HashMap::new();
    for plan in &plans {
        let label = plan.role.label();
        if plan.role != ListenerRole::TorIngress
            && let Some(other) = claimed.insert(plan.requested, label)
        {
            section.fail(format!(
                "{label} and {other} are both configured for {}",
                plan.requested
            ));
        } else if let Some(status) = live {
            report_listener(&mut section, plan, status.listener(plan.role));
        } else {
            probe_plan(&mut section, plan);
        }
    }
    if config.tls.enabled && config.tls.redirect_http {
        section.pass("HTTP requests are redirected to HTTPS");
    }
    section
        .not_run("Public reachability is not tested; check your public URL from another network.");
    section
}

fn report_listener(section: &mut Section, plan: &ListenerPlan, listener: &ListenerStatus) {
    let label = plan.role.label();
    match listener {
        ListenerStatus::Listening(bound)
            if plan.role == ListenerRole::TorIngress || *bound == plan.requested =>
        {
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
        Ok(_) if plan.role == ListenerRole::TorIngress => {
            section.pass(format!("{label} can use a private loopback port"));
        }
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
        Some(CertificateSource::Acme(acme)) => check_directory(
            &mut section,
            "ACME cache directory",
            &data_dir.join(&acme.cache_dir),
            Owner::RustHost,
        ),
        Some(CertificateSource::Manual(_)) | None => {}
    }
    section
}

fn check_tor(config: &Config, live: Option<&RuntimeStatus>, data_dir: &Path) -> Section {
    let mut section = Section::new("Tor");
    if !config.tor.enabled {
        section.not_run("Tor is disabled in settings");
        return section;
    }
    for (label, path) in [
        ("Tor state directory", layout::tor_state(data_dir)),
        ("Tor cache directory", layout::tor_cache(data_dir)),
    ] {
        check_directory(&mut section, label, &path, Owner::RustHost);
        check_no_symlink_chain(&mut section, label, &path);
    }
    match live.map(|status| status.tor) {
        None => section.not_run("Tor bootstrap is not tested because it needs the network"),
        Some(TorPhase::Failed(failure)) => {
            section.warn(format!("Tor failed: {failure}. {}", failure.action()));
        }
        Some(phase @ TorPhase::Ready) => section.pass(format!("Tor is {phase}")),
        Some(phase) => section.not_run(format!("Tor is {phase}")),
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
        enable_png: config.site.enable_png_favicon,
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
    let mut section = Section::new(LOGS);
    let logs = layout::log_dir(data_dir, config);
    if config.logging.enabled {
        check_directory(&mut section, "log directory", &logs, Owner::RustHost);
    } else {
        section.not_run("logging is disabled in settings");
    }
    if !logs.is_dir() {
        section.not_run("doctor.log is not written because the log directory does not exist yet");
    }
    section
}

/// Attempt one local connection per web listener.
fn deep_checks(config: &Config, status: &RuntimeStatus) -> Section {
    let mut section = Section::new("Deep Checks");
    for plan in ListenerPlan::for_config(config) {
        let label = plan.role.label();
        let Some(bound) = status.listener(plan.role).bound_addr() else {
            section.warn(format!(
                "{label} was not tested because it is not listening"
            ));
            continue;
        };
        match probe(bound, DEEP_CONNECT_TIMEOUT) {
            Ok(()) => section.pass(format!("{label} accepted a TCP connection on {bound}")),
            Err(error) => section.warn(format!(
                "{label} did not accept a connection on {bound}: {error}"
            )),
        }
    }
    section.not_run("Certificates, public access and capacity need external tools");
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

fn check_no_symlink_chain(section: &mut Section, label: &str, path: &Path) {
    let mut current = PathBuf::new();
    for component in path.components() {
        current.push(component.as_os_str());
        // An unreadable or missing component is reported by the directory check.
        if current
            .symlink_metadata()
            .is_ok_and(|metadata| metadata.file_type().is_symlink())
        {
            section.fail(format!(
                "{label} path contains a symlink, which Tor storage refuses: {}",
                current.display()
            ));
            return;
        }
    }
}
