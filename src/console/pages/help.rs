use std::fmt::Write as _;

use crate::console::{state::Selection, ui};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum HelpTopic {
    ConsoleControls,
    CliCommands,
    DoctorVsDiagnostics,
    NetworkAndHttps,
    Tor,
    SiteFiles,
    Logs,
    Troubleshooting,
}

impl HelpTopic {
    const ALL: [Self; 8] = [
        Self::ConsoleControls,
        Self::CliCommands,
        Self::DoctorVsDiagnostics,
        Self::NetworkAndHttps,
        Self::Tor,
        Self::SiteFiles,
        Self::Logs,
        Self::Troubleshooting,
    ];

    const fn title(self) -> &'static str {
        match self {
            Self::ConsoleControls => "Console controls",
            Self::CliCommands => "CLI commands",
            Self::DoctorVsDiagnostics => "Doctor vs diagnostics",
            Self::NetworkAndHttps => "Network and HTTPS",
            Self::Tor => "Tor",
            Self::SiteFiles => "Site files",
            Self::Logs => "Logs",
            Self::Troubleshooting => "Troubleshooting",
        }
    }

    const fn body(self) -> &'static [&'static str] {
        match self {
            Self::ConsoleControls => &[
                "Use [M] from the home screen to open the menu.",
                "Use [Esc] to return to the previous page.",
                "Use [Q] only from Home or Menu to quit RustHost.",
            ],
            Self::CliCommands => &[
                "rusthost-cli",
                "rusthost-cli --headless",
                "rusthost-cli --version",
                "rusthost-cli doctor",
                "rusthost-cli doctor --data-dir ./rusthost-data",
            ],
            Self::DoctorVsDiagnostics => &[
                "Doctor runs readiness checks and marks PASS, WARN, FAIL, or NOT RUN.",
                "Diagnostics collects a compact support snapshot for troubleshooting.",
                "Deep Doctor checks stay bounded and avoid public internet probes.",
            ],
            Self::NetworkAndHttps => &[
                "Network shows what each listener is really bound to and a local connection check.",
                "TLS disabled by settings is shown as disabled, not as a warning.",
                "Redirect disabled by settings is shown as off.",
            ],
            Self::Tor => &[
                "Tor status comes from RustHost-managed runtime state.",
                "The TUI does not start, stop, or restart Tor.",
                "If Tor failed, the Tor page says what to fix before restarting RustHost.",
            ],
            Self::SiteFiles => &[
                "Site shows the active site and the files the next reload would use.",
                "Configured error pages must exist, or a reload keeps the previous site.",
                "Large directory scans are bounded to keep the console responsive.",
            ],
            Self::Logs => &[
                "Use [L] from Home to open the log view.",
                "Doctor writes doctor.log when logging is enabled.",
                "Access logs are controlled by the logging setting.",
            ],
            Self::Troubleshooting => &[
                "Run rusthost-cli doctor for preflight checks outside the TUI.",
                "Use Diagnostics when sharing runtime details for support.",
                "Check logs for startup, TLS, Tor, and file-serving errors.",
            ],
        }
    }
}

#[derive(Default)]
pub struct HelpPage {
    selected: Selection,
    open: Selection,
}

impl HelpPage {
    pub const fn up(&mut self) {
        self.selected.up(HelpTopic::ALL.len());
    }

    pub const fn down(&mut self) {
        self.selected.down(HelpTopic::ALL.len());
    }

    pub const fn open_selected(&mut self) {
        self.open = self.selected;
    }
}

pub fn render(page: &HelpPage) -> String {
    let mut out = String::with_capacity(1_536);
    ui::push_header(&mut out, "RustHost Menu / Help");
    out.push_str("\r\n");
    let _ = writeln!(out, "{}\r", ui::bold("Help Topics"));
    out.push_str("\r\n");

    for (index, topic) in HelpTopic::ALL.iter().copied().enumerate() {
        let marker = if index == page.selected.index() {
            ui::bold(">")
        } else {
            " ".to_owned()
        };
        let _ = writeln!(out, "{marker} {}\r", topic.title());
    }

    let topic = HelpTopic::ALL
        .get(page.open.index())
        .copied()
        .unwrap_or(HelpTopic::ConsoleControls);
    out.push_str("\r\n");
    let _ = writeln!(out, "{}\r", ui::bold(topic.title()));
    out.push_str("\r\n");
    for line in topic.body() {
        let _ = writeln!(out, "{line}\r");
    }

    out.push_str("\r\n");
    ui::push_controls_footer(&mut out, "[↑↓/jk] Select  [Enter] Open  [Esc] Back");
    out
}
