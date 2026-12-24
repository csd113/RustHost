//! The menu and its pages. Rendering formats state only; it does no I/O.

pub mod doctor;
pub mod help;
pub mod network;
pub mod settings;
pub mod site;
pub mod tor;

use std::{fmt::Write as _, sync::OnceLock, time::Instant};

use super::{state::DiagnosticsPage, ui};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Page {
    Home,
    Logs,
    Doctor,
    Diagnostics,
    Tor,
    Network,
    Site,
    Settings,
    Help,
}

impl Page {
    pub const ALL: [Self; 9] = [
        Self::Home,
        Self::Logs,
        Self::Doctor,
        Self::Diagnostics,
        Self::Tor,
        Self::Network,
        Self::Site,
        Self::Settings,
        Self::Help,
    ];

    const fn label(self) -> &'static str {
        match self {
            Self::Home => "Home",
            Self::Logs => "Logs",
            Self::Doctor => "Doctor",
            Self::Diagnostics => "Diagnostics",
            Self::Tor => "Tor",
            Self::Network => "Network",
            Self::Site => "Site",
            Self::Settings => "Settings",
            Self::Help => "Help",
        }
    }

    const fn description(self) -> &'static str {
        match self {
            Self::Home => "Return to the main RustHost dashboard.",
            Self::Logs => "Inspect recent RustHost log output.",
            Self::Doctor => "Check config, paths, ports, TLS, Tor, favicon, and runtime safety.",
            Self::Diagnostics => "Collect operator diagnostics for troubleshooting.",
            Self::Tor => "Inspect onion service status and what to do if it failed.",
            Self::Network => "Inspect bind addresses, ports, HTTPS, and local reachability.",
            Self::Site => "Inspect the active site and the files a reload would pick up.",
            Self::Settings => "Review runtime settings and configuration choices.",
            Self::Help => "Find RustHost console help and command guidance.",
        }
    }
}

pub fn render_menu(selected: Page) -> String {
    let mut out = String::with_capacity(512);
    ui::push_header(&mut out, "RustHost Menu");
    out.push_str("\r\n");
    for page in Page::ALL {
        let marker = if page != selected {
            " ".to_owned()
        } else if pulse_visible() {
            ui::bold(">")
        } else {
            ui::dim(">")
        };
        let _ = writeln!(out, "{marker} {}\r", page.label());
    }
    out.push_str("\r\n");
    let _ = writeln!(out, "{}\r", selected.description());
    out.push_str("\r\n");
    ui::push_controls_footer(
        &mut out,
        "[↑↓/jk] Navigate  [Enter] Open  [Esc] Back  [Q] Quit",
    );
    out
}

pub fn render_diagnostics(page: &DiagnosticsPage) -> String {
    let mut out = String::with_capacity(1_024);
    ui::push_header(&mut out, "RustHost Diagnostics");
    out.push_str("\r\n");
    if let Some(report) = &page.report {
        for line in report.lines() {
            let _ = writeln!(out, "{line}\r");
        }
    } else {
        out.push_str("Collecting diagnostics…\r\n");
    }
    if let Some(status) = &page.status {
        out.push_str("\r\n");
        let _ = writeln!(out, "{}\r", ui::dim(status));
    }
    out.push_str("\r\n");
    ui::push_controls_footer(
        &mut out,
        "[C] Copy diagnostics  [R] Refresh  [X] Clear status  [Esc] Back",
    );
    out
}

/// Blink the selection from a monotonic clock, unaffected by time changes.
fn pulse_visible() -> bool {
    static EPOCH: OnceLock<Instant> = OnceLock::new();
    let epoch = *EPOCH.get_or_init(Instant::now);
    (epoch.elapsed().as_millis() / 700).is_multiple_of(2)
}

#[cfg(test)]
#[path = "../../../tests/unit/console/pages.rs"]
mod tests;
