//! The state of the instance as one answer for the page.

use std::time::{SystemTime, UNIX_EPOCH};

use serde_json::{Map, Value, json};

use super::{Admin, access::AdminView, watch::Topic};
use crate::{
    app::views::MISSING_FOLDER,
    host::{
        config::{Config, loader::Origins},
        runtime::{
            address,
            status::{CertStatus, ListenerRole, ListenerStatus, RuntimeStatus},
        },
    },
};

const EXPIRY_WARNING_SECS: u64 = 30 * 24 * 60 * 60;

fn unix(time: SystemTime) -> Option<u64> {
    let since = time.duration_since(UNIX_EPOCH).ok()?;
    Some(since.as_secs())
}

fn listener(status: &RuntimeStatus, role: ListenerRole) -> Value {
    let state = status.listener(role);
    let label = match state {
        ListenerStatus::Inactive => "off",
        ListenerStatus::Starting => "starting",
        ListenerStatus::Listening(_) => "listening",
        ListenerStatus::Draining => "stopping",
        ListenerStatus::Stopped => "stopped",
        ListenerStatus::Failed(_) => "failed",
    };
    let bound = state.bound_addr();
    let url = bound.map(|bound| {
        if role == ListenerRole::Https {
            address::https_url(bound)
        } else {
            address::http_url(bound)
        }
    });
    let problem = match state {
        ListenerStatus::Failed(reason) => Some(reason),
        _ => None,
    };
    json!({
        "name": role.label(),
        "state": label,
        "url": url,
        "address": bound.map(|bound| bound.to_string()),
        "problem": problem,
    })
}

fn warning(level: &str, section: &str, text: impl Into<String>) -> Value {
    json!({ "level": level, "section": section, "text": text.into() })
}

/// What needs attention, the most urgent first.
fn warnings(admin: &Admin, status: &RuntimeStatus, account: &AdminView) -> Vec<Value> {
    let mut warnings = Vec::new();
    if !status.ready {
        warnings.push(warning(
            "error",
            "overview",
            "RustHost is not ready to serve the site.",
        ));
    }
    for listener in [&status.http, &status.https] {
        if let ListenerStatus::Failed(reason) = listener {
            warnings.push(warning("error", "overview", reason));
        }
    }
    let app = admin.watch.value(Topic::App);
    let app_state = app
        .as_ref()
        .and_then(|app| app.get("state"))
        .and_then(Value::as_str);
    let problem = app.as_ref().and_then(|app| app.get("problem"));
    match app_state {
        Some("static" | "empty") => match problem.and_then(Value::as_str) {
            Some(MISSING_FOLDER) => warnings.push(warning(
                "error",
                "application",
                "The site folder is missing. Visitors get an error page (503).",
            )),
            // A package that could not be installed. The site is as before.
            Some(problem) => warnings.push(warning("warning", "application", problem)),
            None => {}
        },
        Some("awaiting-approval") => warnings.push(warning(
            "warning",
            "application",
            "Review the application package before installing it. Your site is unchanged.",
        )),
        Some("unavailable") => warnings.push(warning(
            "error",
            "application",
            "The application cannot run. Visitors get an error page (503).",
        )),
        Some("requested") => warnings.push(warning(
            "error",
            "application",
            "The site is offline (503) pending application approval.",
        )),
        _ => {}
    }
    let plugins = admin.watch.value(Topic::Plugins);
    let plugins = plugins
        .as_ref()
        .and_then(|overview| overview.get("plugins"))
        .and_then(Value::as_array);
    for plugin in plugins.into_iter().flatten() {
        let text = |key: &str| plugin.get(key).and_then(Value::as_str).unwrap_or_default();
        if matches!(text("state"), "unhealthy" | "unusable") || text("service") == "failed" {
            let text = format!(
                "The plugin “{}” is unavailable. Check its status.",
                text("id")
            );
            warnings.push(warning("error", "plugins", text));
        } else if text("service") == "degraded" {
            warnings.push(warning(
                "warning",
                "plugins",
                format!("The plugin “{}” reports degraded service.", text("id")),
            ));
        }
    }
    let now = unix(SystemTime::now()).unwrap_or(0);
    let expires = status.certificate_expires.and_then(unix);
    if let Some(expires) = expires.filter(|expires| *expires < now + EXPIRY_WARNING_SECS) {
        let days = expires.saturating_sub(now) / (24 * 60 * 60);
        warnings.push(if expires <= now {
            warning("error", "overview", "The HTTPS certificate has expired.")
        } else {
            warning(
                "warning",
                "overview",
                match days {
                    0 => "The HTTPS certificate expires in less than 24 hours.".to_owned(),
                    1 => "The HTTPS certificate expires in less than 48 hours.".to_owned(),
                    _ => format!("The HTTPS certificate expires in about {days} days."),
                },
            )
        });
    }
    if account.factory_password {
        warnings.push(warning(
            "warning",
            "account",
            "Change the default administrator password and choose your own username. \
             Any user or program on this computer could use the default login.",
        ));
    }
    warnings
}

/// Everything the page shows by itself. Answers from memory.
pub fn status(admin: &Admin) -> Value {
    let status = admin.state.snapshot();
    let counted = admin.metrics.snapshot();
    let account = admin.access.view();
    let certificate = match status.certificate {
        CertStatus::Unknown => None,
        CertStatus::SelfSigned => Some("self-signed"),
        CertStatus::Manual => Some("manual"),
    };
    let warnings = warnings(admin, &status, &account);
    let mut answer = json!({
        "version": crate::version::package_version(),
        "now": unix(SystemTime::now()),
        "uptime": counted.uptime.as_secs(),
        "requests": counted.requests,
        "errors": counted.errors,
        "ready": status.ready,
        "listeners": [
            listener(&status, status.http_role),
            listener(&status, ListenerRole::Https),
        ],
        "certificate": certificate.map(|kind| json!({
            "kind": kind,
            "expires": status.certificate_expires.and_then(unix),
        })),
        "site": status.site.as_ref().map(|site| json!({
            "files": site.counts.files,
            "bytes": site.counts.bytes,
            "partial": site.counts.partial,
        })),
        "site_url": status.local_url(),
        "process": admin.watch.samples(),
        "operations": admin.operations.lasting(),
        "update_history": admin.management.update_history(),
        "warnings": warnings,
        "account": account,
    });
    if let Some(answer) = answer.as_object_mut() {
        for topic in Topic::ALL {
            answer.insert(topic.name().to_owned(), admin.watch.reading(topic));
        }
    }
    answer
}

/// The settings this process started with. The file is not read again: later
/// changes count only after a restart.
pub fn settings(config: &Config, origins: &Origins) -> Value {
    let mut rows = Vec::new();
    // Every setting has a JSON form.
    if let Ok(Value::Object(mut sections)) = serde_json::to_value(config) {
        // The default depends on the effective job budget, even when omitted.
        if let Some(limit) = sections
            .get_mut("plugins")
            .and_then(|plugins| plugins.get_mut("max_nested_calls"))
        {
            *limit = Value::from(config.plugins.nested_calls());
        }
        add_rows("", &sections, origins, &mut rows);
    }
    Value::Array(rows)
}

fn add_rows(prefix: &str, values: &Map<String, Value>, origins: &Origins, rows: &mut Vec<Value>) {
    for (key, value) in values {
        let name = format!("{prefix}{key}");
        match value {
            // Where the private key is needs nobody to know.
            Value::Object(_) if name == "tls.manual_cert" => rows.push(json!({
                "key": name,
                "value": "set",
                "origin": origins.of("tls.manual_cert.cert_path"),
            })),
            Value::Object(inner) => add_rows(&format!("{name}."), inner, origins, rows),
            Value::Array(entries) if name == "redirects" => rows.push(json!({
                "key": name,
                "value": entries.len(),
                "unit": "rules",
                "origin": origins.of(&name),
            })),
            // They name folders of this computer.
            Value::Array(entries) if name == "packages.build_folders" => rows.push(json!({
                "key": name,
                "value": entries.len(),
                "unit": "folders",
                "origin": origins.of(&name),
            })),
            value => rows.push(json!({
                "key": name,
                "value": value,
                "origin": origins.of(&name),
            })),
        }
    }
}
