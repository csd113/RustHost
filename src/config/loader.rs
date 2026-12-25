//! # Config Loader

use super::{Config, RESPONSE_IDLE_SECS};
use crate::{AppError, Result, storage::layout::relative_path_problem};
use hyper::http::uri::Authority;
use serde::Serialize;
use std::{collections::BTreeMap, path::Path};

/// Where the value of a setting comes from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum Origin {
    Default,
    File,
    CommandLine,
}

/// The settings, such as `server.port`, that do not have their defaults because
/// somebody named them. The same value as the default counts as well.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Origins(BTreeMap<String, Origin>);

impl Origins {
    fn read(raw: &str) -> Self {
        let mut origins = Self::default();
        // The same text was parsed before, so it is a table.
        if let Ok(table) = raw.parse() {
            origins.add("", &table);
        }
        origins
    }

    fn add(&mut self, prefix: &str, table: &toml::Table) {
        for (key, value) in table {
            let name = format!("{prefix}{key}");
            if let toml::Value::Table(inner) = value {
                self.add(&format!("{name}."), inner);
            } else {
                self.0.insert(name, Origin::File);
            }
        }
    }

    pub fn set_by_command_line(&mut self, setting: &str) {
        self.0.insert(setting.to_owned(), Origin::CommandLine);
    }

    pub fn of(&self, setting: &str) -> Origin {
        self.0.get(setting).copied().unwrap_or(Origin::Default)
    }
}

/// Load and validate the configuration from `path`.
///
/// # Errors
///
/// Returns [`AppError::ConfigLoad`] if the file cannot be read or is
/// malformed TOML, or [`AppError::ConfigValidation`] if any field fails
/// semantic validation.
#[must_use = "the loaded Config must be used to start the server"]
pub fn load(path: &Path) -> Result<Config> {
    load_with_origins(path).map(|(config, _)| config)
}

/// Like [`load`], and also say where the values come from.
///
/// # Errors
/// Fails as [`load`] does.
pub fn load_with_origins(path: &Path) -> Result<(Config, Origins)> {
    let raw = std::fs::read_to_string(path)
        .map_err(|e| AppError::ConfigLoad(format!("Cannot read {}: {e}", path.display())))?;

    let config: Config = toml::from_str(&raw)
        .map_err(|e| AppError::ConfigLoad(format!("{} is malformed: {e}", path.display())))?;

    validate(&config)?;
    Ok((config, Origins::read(&raw)))
}

fn check_relative(setting: &str, path: &str, errors: &mut Vec<String>) {
    if let Some(problem) = relative_path_problem(path) {
        errors.push(format!("{setting} {problem}"));
    }
}

fn validate_redirects(cfg: &Config, errors: &mut Vec<String>) {
    for (idx, rule) in cfg.redirects.iter().enumerate() {
        let prefix = format!("[[redirects]] entry {}", idx.saturating_add(1));
        if rule.from.is_empty() {
            errors.push(format!("{prefix}: from must not be empty"));
        } else {
            if !rule.from.starts_with('/') {
                errors.push(format!("{prefix}: from must start with '/'"));
            }
            if rule.from.chars().any(char::is_control) {
                errors.push(format!(
                    "{prefix}: from must not contain control characters"
                ));
            }
        }

        if rule.to.is_empty() {
            errors.push(format!("{prefix}: to must not be empty"));
        } else if rule.to.chars().any(char::is_control) {
            errors.push(format!("{prefix}: to must not contain control characters"));
        } else if !rule.to.is_ascii() {
            errors.push(format!(
                "{prefix}: to must be ASCII so it can be emitted safely as an HTTP Location header"
            ));
        }

        if !matches!(rule.status, 301 | 302) {
            errors.push(format!(
                "{prefix}: status must be either 301 or 302, got {}",
                rule.status
            ));
        }
    }
}

fn validate_server(cfg: &Config, errors: &mut Vec<String>) {
    // max_connections = 0 deadlocks the semaphore (never grants permits).
    // Values > 65_535 are impractical for most OS-level connection limits.
    if cfg.server.max_connections == 0 {
        errors.push("[server] max_connections must be at least 1".into());
    }
    if cfg.server.max_connections > 65_535 {
        errors.push(format!(
            "[server] max_connections = {} exceeds the practical limit of 65535",
            cfg.server.max_connections
        ));
    }

    // max_connections_per_ip = 0 makes every connection fail immediately.
    // max_connections_per_ip > max_connections makes the per-IP guard useless.
    if cfg.server.max_connections_per_ip == 0 {
        errors.push("[server] max_connections_per_ip must be at least 1".into());
    }
    if cfg.server.max_connections_per_ip > cfg.server.max_connections {
        errors.push(format!(
            "[server] max_connections_per_ip ({}) must be ≤ max_connections ({})",
            cfg.server.max_connections_per_ip, cfg.server.max_connections
        ));
    }
    if cfg.server.shutdown_grace_secs == 0 {
        errors.push("[server] shutdown_grace_secs must be at least 1".into());
    }
    if !RESPONSE_IDLE_SECS.contains(&cfg.server.response_idle_secs) {
        errors.push(format!(
            "[server] response_idle_secs must be from {} to {}",
            RESPONSE_IDLE_SECS.start(),
            RESPONSE_IDLE_SECS.end()
        ));
    }
}

fn validate_site(cfg: &Config, errors: &mut Vec<String>) {
    if cfg.site.directory.is_empty() {
        errors.push("[site] directory must not be empty".into());
    }
    if cfg.site.index_file.is_empty() {
        errors.push("[site] index_file must not be empty".into());
    } else if cfg.site.index_file.contains('\0')
        || Path::new(&cfg.site.index_file).file_name() != Some(cfg.site.index_file.as_ref())
    {
        errors.push("[site] index_file must be a filename only, not a path".into());
    }

    {
        let dir_path = Path::new(&cfg.site.directory);
        check_relative("[site] directory", &cfg.site.directory, errors);
        // Allow at most one Normal component (simple directory name only).
        if dir_path
            .components()
            .filter(|c| matches!(c, std::path::Component::Normal(_)))
            .count()
            > 1
        {
            errors.push("[site] directory must be a directory name only, not a path".into());
        }
    }

    if let Some(error_404) = &cfg.site.error_404 {
        check_relative("[site] error_404", error_404, errors);
    }
    if let Some(error_503) = &cfg.site.error_503 {
        check_relative("[site] error_503", error_503, errors);
    }
    if cfg.site.favicon.is_empty() {
        errors.push("[site] favicon must not be empty".into());
    } else {
        check_relative("[site] favicon", &cfg.site.favicon, errors);
        let ext = std::path::Path::new(&cfg.site.favicon)
            .extension()
            .and_then(|ext| ext.to_str())
            .map(str::to_ascii_lowercase);
        if !matches!(ext.as_deref(), Some("ico" | "png" | "svg")) {
            errors.push("[site] favicon must end in .ico, .png, or .svg".into());
        }
    }
}

fn validate_plugins(cfg: &Config, errors: &mut Vec<String>) {
    let (plugins, packages) = (&cfg.plugins, &cfg.packages);
    for (name, value) in [
        ("[plugins] max_active_jobs", u64::from(plugins.active_jobs)),
        ("[plugins] max_queued_jobs", u64::from(plugins.queued_jobs)),
        ("[packages] max_plugin_size", packages.plugin_size),
        ("[packages] max_app_size", packages.app_size),
        ("[packages] max_unpacked_size", packages.unpacked_size),
        ("[packages] max_files", u64::from(packages.files)),
        ("[packages] max_expansion", u64::from(packages.expansion)),
    ] {
        if value == 0 {
            errors.push(format!("{name} must be at least 1"));
        }
    }
    for folder in &packages.build_folders {
        if !folder.is_absolute() {
            errors.push(format!(
                "[packages] build_folders: '{}' must be a complete path",
                folder.display()
            ));
        }
    }
}

fn validate(cfg: &Config) -> Result<()> {
    let mut errors = Vec::new();
    validate_server(cfg, &mut errors);
    validate_site(cfg, &mut errors);

    // [logging]
    if cfg.logging.file.is_empty() {
        errors.push("[logging] file must not be empty".into());
    }

    check_relative("[logging] file", &cfg.logging.file, &mut errors);

    // [console]
    if cfg.console.refresh_rate_ms < 100 {
        errors.push(format!(
            "[console] refresh_rate_ms = {} is below the minimum of 100 ms",
            cfg.console.refresh_rate_ms
        ));
    }

    // [identity]
    if cfg.identity.instance_name.is_empty() {
        errors.push("[identity] instance_name must not be empty".into());
    }
    if cfg.identity.instance_name.chars().count() > 32 {
        errors.push(format!(
            "[identity] instance_name is {} characters; maximum is 32",
            cfg.identity.instance_name.chars().count()
        ));
    }
    // Prevent ANSI/VT escape-sequence injection into the terminal dashboard.
    if cfg.identity.instance_name.chars().any(char::is_control) {
        errors.push("[identity] instance_name must not contain control characters".into());
    }

    validate_redirects(cfg, &mut errors);

    if cfg.tls.redirect_http && !cfg.tls.enabled {
        errors.push("[tls] redirect_http requires [tls] enabled = true".into());
    }
    validate_plugins(cfg, &mut errors);
    for host in &cfg.admin.hosts {
        let is_host = host
            .parse::<Authority>()
            .is_ok_and(|host| !host.host().is_empty() && !host.as_str().contains(['@', '*']));
        if !is_host {
            errors.push(format!(
                "[admin] hosts: '{host}' is not a host name, with or without a port"
            ));
        }
    }
    if errors.is_empty() {
        Ok(())
    } else {
        Err(AppError::ConfigValidation(errors))
    }
}

#[cfg(test)]
#[path = "../../tests/unit/config/loader.rs"]
mod tests;
