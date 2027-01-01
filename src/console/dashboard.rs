//! The dashboard and the other full-screen views.

use std::{fmt::Write as _, path::Path};

use super::{ui, viewport::Viewport};
use crate::{
    app::views::MISSING_FOLDER,
    host::{
        config::Config,
        runtime::{
            address,
            metrics::{MetricsSnapshot, format_bytes, format_uptime},
            status::{CertStatus, ListenerStatus, RuntimeStatus},
        },
    },
    management::{AdminView, AppView, SiteState, TorState, TorView, text},
    platform::{
        logging,
        storage::{display::display_path, layout},
    },
};

/// What the management service last answered, if it did.
pub struct Views<'a> {
    pub tor: Option<&'a TorView>,
    pub app: Option<&'a AppView>,
    pub admin: Option<&'a AdminView>,
}

pub fn render_dashboard(
    message: Option<&str>,
    status: &RuntimeStatus,
    metrics: MetricsSnapshot,
    config: &Config,
    data_dir: &Path,
    views: &Views<'_>,
    size: (u16, u16),
) -> String {
    let Views { tor, app, admin } = *views;
    let mut out = String::with_capacity(1_024);
    let compact = size.1 < 32;
    let gap = if compact { "" } else { "\r\n" };
    if compact {
        let _ = writeln!(out, "{}", ui::bold(&config.identity.instance_name));
    } else {
        ui::push_header(&mut out, &config.identity.instance_name);
    }
    out.push_str(gap);
    // ── Status ───────────────────────────────────────────────────────────────
    let _ = writeln!(out, "{}\r", ui::bold("Status"));
    render_listener_status(&mut out, status);
    if let Some(tor) = tor {
        let _ = writeln!(out, " Tor : {}\r", tor_status(tor));
    }
    if let Some(message) = message {
        let _ = writeln!(out, " Status : {}\r", ui::yellow(message));
    }
    out.push_str(gap);
    // ── Endpoints ────────────────────────────────────────────────────────────
    let _ = writeln!(out, "{}\r", ui::bold("Endpoints"));
    if let Some(bound) = status.http.bound_addr() {
        let url = address::http_url(bound);
        let _ = writeln!(out, " {} : {url}\r", status.http_role.label());
    }
    if let Some(bound) = status.https.bound_addr() {
        let url = ui::green(&address::https_url(bound));
        let _ = writeln!(out, " HTTPS : {url}\r");
    }
    if let Some((tor, address)) = tor.and_then(|tor| Some((tor, tor.onion_address.as_ref()?)))
        && tor.state == TorState::Published
    {
        let url = ui::green(&format!("http://{address}"));
        let _ = writeln!(out, " Tor : {url}\r");
    }
    if let Some(admin) = admin {
        let shown = match (&admin.url, &admin.problem) {
            (Some(url), _) if admin.factory_password => {
                format!("{url} {}", ui::yellow("(sign-in is still admin / admin)"))
            }
            (Some(url), _) => url.clone(),
            (None, Some(_)) => ui::red("not available, see Administration in the menu"),
            (None, None) => ui::dim("off"),
        };
        let _ = writeln!(out, " Admin : {shown}\r");
    }
    out.push_str(gap);
    // ── Site ─────────────────────────────────────────────────────────────────
    let _ = writeln!(out, "{}\r", ui::bold("Site"));
    let _ = writeln!(
        out,
        " Directory : {}\r",
        display_path(&layout::site_root(data_dir, config))
    );
    if app.is_some_and(|view| view.problem.as_deref() == Some(MISSING_FOLDER)) {
        let _ = writeln!(
            out,
            " Served : {}\r",
            ui::red(&format!("503, {MISSING_FOLDER}"))
        );
    } else {
        if let Some(app) = app {
            let _ = writeln!(out, " Served : {}\r", served(app));
        }
        if let Some(site) = &status.site {
            let counts = site.counts;
            let note = if counts.partial { " (partial)" } else { "" };
            let _ = writeln!(
                out,
                " Files : {}   Size : {}{note}\r",
                counts.files,
                format_bytes(counts.bytes)
            );
        }
    }
    out.push_str(gap);
    // ── Activity ─────────────────────────────────────────────────────────────
    let _ = writeln!(out, "{}\r", ui::bold("Activity"));
    let uptime = format_uptime(metrics.uptime);
    let err_str = if metrics.errors > 0 {
        ui::red(&metrics.errors.to_string())
    } else {
        metrics.errors.to_string()
    };
    let controls = "[H] Help [R] Reload [O] Open [L] Logs [M] Menu [Q] Quit";
    let mut footer = String::new();
    if compact {
        let _ = writeln!(
            out,
            " Uptime {uptime}  Requests {}  Errors {err_str}",
            metrics.requests
        );
        footer.push_str(controls);
    } else {
        let _ = writeln!(out, " Uptime : {uptime}\r");
        let _ = writeln!(out, " Requests : {}\r", metrics.requests);
        let _ = writeln!(out, " Errors : {err_str}\r");
        out.push_str(gap);
        ui::push_controls_footer(&mut footer, controls);
    }
    Viewport::default().compose(&out, &footer, size)
}

fn render_listener_status(out: &mut String, status: &RuntimeStatus) {
    let _ = writeln!(
        out,
        " {} : {}\r",
        status.http_role.label(),
        listener_status(&status.http)
    );
    let https = listener_status(&status.https);
    let cert = match status.certificate {
        CertStatus::Unknown => String::new(),
        CertStatus::SelfSigned => " · self-signed".into(),
        CertStatus::Manual => " · manual cert".into(),
    };
    let _ = writeln!(out, " HTTPS : {https}{cert}\r");
}

fn listener_status(status: &ListenerStatus) -> String {
    match status {
        ListenerStatus::Inactive => ui::dim("DISABLED"),
        ListenerStatus::Starting => ui::yellow("STARTING…"),
        ListenerStatus::Listening(address) => ui::green(&format!("LISTENING ({address})")),
        ListenerStatus::Draining => ui::yellow("DRAINING"),
        ListenerStatus::Stopped => ui::dim("STOPPED"),
        ListenerStatus::Failed(reason) => ui::red(&format!("FAILED ({reason})")),
    }
}

/// Whether the folder itself is the site.
fn served(view: &AppView) -> String {
    let name = view.app.as_ref().map_or_else(String::new, |app| {
        format!("{} {}", text::printable(app.id.as_str()), app.version)
    });
    match view.state {
        SiteState::Static if view.manifest_in_site.is_some() => {
            "static files, including an app.toml (see Application in the menu)".to_owned()
        }
        SiteState::Static => "static files".to_owned(),
        SiteState::Empty => "the placeholder page".to_owned(),
        SiteState::AwaitingApproval => {
            ui::yellow("static files; an application waits for your approval")
        }
        SiteState::Requested => ui::yellow("503, an application waits for your approval"),
        SiteState::Active => ui::green(&format!("application {name}")),
        SiteState::Unavailable => ui::red(&format!("503, application {name} cannot run")),
    }
}

/// What the plugin says, so it is never shown as something `RustHost` checked.
fn tor_status(tor: &TorView) -> String {
    let label = tor.state.label();
    match tor.state {
        TorState::NotInstalled | TorState::Disabled | TorState::Stopped => ui::dim(label),
        TorState::Published => ui::green(&format!("{label} (says the plugin)")),
        TorState::Failed => ui::red(label),
        _ => ui::yellow(label),
    }
}

// ─── Log view ────────────────────────────────────────────────────────────────
pub fn render_log_view(show_timestamps: bool) -> String {
    let lines = logging::recent_lines(40);
    let mut out = String::with_capacity(2_048);
    ui::push_header(&mut out, "RustHost — Log View");
    for line in &lines {
        let display = if show_timestamps {
            line.as_str()
        } else {
            strip_timestamp(line)
        };
        let _ = writeln!(out, "{}\r", clean_log_line(display));
    }
    out.push_str("\r\n");
    ui::push_controls_footer(&mut out, "[L] Back to dashboard");
    out
}
// ─── Help ────────────────────────────────────────────────────────────────────
pub fn render_help() -> String {
    let mut out = String::with_capacity(512);
    ui::push_header(&mut out, "RustHost — Help");
    out.push_str("\r\n");
    let _ = writeln!(out, " {} Show this help screen\r", ui::bold("[H]"));
    let _ = writeln!(
        out,
        " {} Rescan site directory and update stats\r",
        ui::bold("[R]")
    );
    let _ = writeln!(
        out,
        " {} Open local URL in system browser\r",
        ui::bold("[O]")
    );
    let _ = writeln!(out, " {} Toggle log view\r", ui::bold("[L]"));
    let _ = writeln!(out, " {} Open the menu\r", ui::bold("[M]"));
    let _ = writeln!(out, " {} Quit RustHost\r", ui::bold("[Q]"));
    out.push_str("\r\n");
    let _ = writeln!(
        out,
        "{}\r",
        ui::dim("Press Esc to return to the dashboard.")
    );
    let _ = writeln!(out, "{}\r", ui::RULE);
    out
}
// ─── Confirm quit ─────────────────────────────────────────────────────────────
pub fn render_confirm_quit() -> String {
    let mut out = String::with_capacity(256);
    ui::push_header(&mut out, "Quit RustHost?");
    out.push_str("\r\n");
    let _ = writeln!(
        out,
        " The server will stop accepting connections and background services.\r"
    );
    out.push_str("\r\n");
    let _ = writeln!(
        out,
        " {} Quit {} Cancel\r",
        ui::bold("[Y]"),
        ui::bold("[N]")
    );
    out.push_str("\r\n");
    let _ = writeln!(out, "{}\r", ui::RULE);
    out
}
pub fn render_shutdown() -> String {
    let mut out = String::with_capacity(512);
    ui::push_header(&mut out, "Shutdown requested");
    out.push_str("\r\n");
    let _ = writeln!(out, " Stopping web server and background services...\r");
    out.push_str("\r\n");
    let _ = writeln!(out, " RustHost will exit when cleanup is complete.\r");
    let _ = writeln!(out, "{}\r", ui::RULE);
    out
}
// ─── Helpers ─────────────────────────────────────────────────────────────────
fn strip_timestamp(line: &str) -> &str {
    let mut parts = line.splitn(3, ']');
    parts.next();
    parts.next();
    parts.next().map_or(line, str::trim_start)
}

fn clean_log_line(line: &str) -> String {
    // Single pass: drop box-drawing border characters, then trim. Avoids the
    // four intermediate `String::replace` allocations per line per frame.
    let filtered: String = line
        .chars()
        .filter(|c| !matches!(c, '╔' | '═' | '╗' | '╠' | '╣' | '╚' | '╝' | '║'))
        .collect();
    filtered.trim().to_owned()
}
