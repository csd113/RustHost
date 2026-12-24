//! The dashboard and the other full-screen views.

use std::{fmt::Write as _, path::Path};

use super::{pages::tor, ui};
use crate::{
    config::Config,
    logging,
    runtime::{
        address,
        metrics::{MetricsSnapshot, format_bytes, format_uptime},
        status::{AcmeStatus, CertStatus, ListenerStatus, RuntimeStatus, TorPhase},
    },
    storage::{display::display_path, layout},
};

pub fn render_dashboard(
    message: Option<&str>,
    status: &RuntimeStatus,
    metrics: MetricsSnapshot,
    config: &Config,
    data_dir: &Path,
) -> String {
    let mut out = String::with_capacity(1_024);
    ui::push_header(&mut out, &config.identity.instance_name);
    out.push_str("\r\n");
    // ── Status ───────────────────────────────────────────────────────────────
    let _ = writeln!(out, "{}\r", ui::bold("Status"));
    render_listener_status(&mut out, status);
    let _ = writeln!(out, " Tor : {}\r", tor::phase_label(status.tor));
    if let TorPhase::Failed(failure) = status.tor {
        let _ = writeln!(out, " {}\r", failure.action());
    }
    if let Some(message) = message {
        let _ = writeln!(out, " Status : {}\r", ui::yellow(message));
    }
    out.push_str("\r\n");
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
    let onion = status.onion_address.as_ref().map_or_else(
        || {
            ui::dim(match status.tor {
                TorPhase::Disabled => "(disabled)",
                TorPhase::Starting => "(bootstrapping…)",
                TorPhase::Reconnecting
                | TorPhase::RetryScheduled {
                    attempt: _,
                    limit: _,
                    delay: _,
                } => "(reconnecting…)",
                TorPhase::Ready | TorPhase::Draining | TorPhase::Stopped | TorPhase::Failed(_) => {
                    "(unavailable)"
                }
            })
        },
        |onion| format!("http://{onion}"),
    );
    let _ = writeln!(out, " Onion : {onion}\r");
    out.push_str("\r\n");
    // ── Site ─────────────────────────────────────────────────────────────────
    let _ = writeln!(out, "{}\r", ui::bold("Site"));
    let _ = writeln!(
        out,
        " Directory : {}\r",
        display_path(&layout::site_root(data_dir, config))
    );
    if let Some(site) = &status.site {
        let _ = writeln!(out, " Files : {}\r", site.file_count);
        let _ = writeln!(out, " Size : {}\r", format_bytes(site.total_bytes));
    }
    out.push_str("\r\n");
    // ── Activity ─────────────────────────────────────────────────────────────
    let _ = writeln!(out, "{}\r", ui::bold("Activity"));
    let _ = writeln!(out, " Uptime : {}\r", format_uptime(metrics.uptime));
    let _ = writeln!(out, " Requests : {}\r", metrics.requests);
    render_visitors(&mut out, metrics.unique_visitors);
    let err_str = if metrics.errors > 0 {
        ui::red(&metrics.errors.to_string())
    } else {
        metrics.errors.to_string()
    };
    let _ = writeln!(out, " Errors : {err_str}\r");
    out.push_str("\r\n");
    // ── Key bar ───────────────────────────────────────────────────────────────
    ui::push_controls_footer(
        &mut out,
        "[H] Help [R] Reload [O] Open [L] Logs [M] Menu [Q] Quit",
    );
    out
}

fn render_listener_status(out: &mut String, status: &RuntimeStatus) {
    let _ = writeln!(
        out,
        " {} : {}\r",
        status.http_role.label(),
        listener_status(&status.http)
    );
    let https = listener_status(&status.https);
    let cert = match &status.certificate {
        CertStatus::Unknown => String::new(),
        CertStatus::SelfSigned => " · self-signed".into(),
        CertStatus::Acme { domain } if domain.is_empty() => " · Let's Encrypt".into(),
        CertStatus::Acme { domain } => format!(" · Let's Encrypt ({domain})"),
        CertStatus::Manual => " · manual cert".into(),
    };
    let _ = writeln!(out, " HTTPS : {https}{cert}\r");
    if status.tor_ingress != ListenerStatus::Inactive {
        let _ = writeln!(
            out,
            " Tor ingress : {}\r",
            listener_status(&status.tor_ingress)
        );
    }
    let acme = match &status.acme {
        AcmeStatus::Inactive => return,
        AcmeStatus::Starting => ui::yellow("STARTING"),
        AcmeStatus::Available => ui::green("CERTIFICATE AVAILABLE"),
        AcmeStatus::Retrying(reason) => ui::yellow(&format!("RETRYING ({reason})")),
        AcmeStatus::Failed(reason) => ui::red(&format!("FAILED ({reason})")),
        AcmeStatus::Stopped => ui::dim("STOPPED"),
    };
    let _ = writeln!(out, " ACME : {acme}\r");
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
pub fn render_shutdown(tor_enabled: bool) -> String {
    let mut out = String::with_capacity(512);
    ui::push_header(&mut out, "Shutdown requested");
    out.push_str("\r\n");
    let _ = writeln!(out, " Stopping web server and background services...\r");
    if tor_enabled {
        let _ = writeln!(
            out,
            " Tor cleanup may take a few seconds while active streams close.\r"
        );
    }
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
// ─── Unit tests ───────────────────────────────────────────────────────────────
fn render_visitors(out: &mut String, count: usize) {
    let _ = writeln!(out, " Unique visitors : {}\r", visitor_count_label(count));
}

fn visitor_count_label(count: usize) -> String {
    let suffix = if count >= crate::runtime::metrics::MAX_TRACKED_VISITORS {
        "+"
    } else {
        ""
    };
    format!("{count}{suffix}")
}
