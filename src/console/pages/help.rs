use std::fmt::Write as _;

use crate::console::{state::Selection, ui};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum HelpTopic {
    ConsoleControls,
    CliCommands,
    NetworkAndHttps,
    SiteFiles,
    Logs,
    Troubleshooting,
}

impl HelpTopic {
    const ALL: [Self; 6] = [
        Self::ConsoleControls,
        Self::CliCommands,
        Self::NetworkAndHttps,
        Self::SiteFiles,
        Self::Logs,
        Self::Troubleshooting,
    ];

    const fn title(self) -> &'static str {
        match self {
            Self::ConsoleControls => "Console controls",
            Self::CliCommands => "CLI commands",
            Self::NetworkAndHttps => "Network and HTTPS",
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
                "rusthost-engine",
                "rusthost-engine --headless",
                "rusthost-engine --version",
                "rusthost-engine doctor",
                "rusthost-engine doctor --data-dir ./rusthost-data",
                "rusthost-engine app status",
                "rusthost-engine plugin list",
                "rusthost-engine tor status",
                "rusthost-engine admin status",
                "rusthost-engine --help lists every command.",
            ],
            Self::NetworkAndHttps => &[
                "Network shows what each listener is really bound to and a local connection check.",
                "TLS disabled by settings is shown as disabled, not as a warning.",
                "Redirect disabled by settings is shown as off.",
                "The administration page has its own port, 9080 by default, on this computer only.",
                "Use an SSH tunnel or a VPN to open it from elsewhere.",
            ],
            Self::SiteFiles => &[
                "Site shows the active site and the files the next reload would use.",
                "A folder with an app.toml stays a static site until you approve it.",
                "Application builds [B], checks [P], installs [I] and manages .rha packages.",
                "During review, [T] selects the next optional grant and [Space] toggles it.",
                "[S] opens application settings, secrets and limits, including for a waiting package.",
                "Configured error pages must exist, or a reload keeps the previous site.",
                "Large directory scans are bounded to keep the console responsive.",
            ],
            Self::Logs => &[
                "Use [L] from Home to open the log view.",
                "Access logs are controlled by the logging setting.",
            ],
            Self::Troubleshooting => &[
                "Run rusthost-engine doctor for preflight checks outside the TUI.",
                "Doctor marks each check PASS, WARN, FAIL, or NOT RUN.",
                "Check logs for startup, TLS, and file-serving errors.",
                "Locked out of the administration page? Reset it under Administration.",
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
