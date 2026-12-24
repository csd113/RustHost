use std::fmt::Write as _;

use crate::{
    console::{state::Selection, ui},
    runtime::status::{RuntimeStatus, TorPhase},
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TorAction {
    Restart,
    CopyOnion,
    Diagnostics,
    Explain,
    Back,
}

impl TorAction {
    pub const ALL: [Self; 5] = [
        Self::Restart,
        Self::CopyOnion,
        Self::Diagnostics,
        Self::Explain,
        Self::Back,
    ];

    fn label(self) -> String {
        match self {
            Self::Restart => ui::dim("Restart Tor: not supported yet"),
            Self::CopyOnion => "Copy onion address".to_owned(),
            Self::Diagnostics => "Open diagnostics".to_owned(),
            Self::Explain => "Explain current status".to_owned(),
            Self::Back => "Back".to_owned(),
        }
    }
}

#[derive(Default)]
pub struct TorPage {
    pub selected: Selection,
    pub status: Option<String>,
    pub show_details: bool,
}

impl TorPage {
    pub fn selected_action(&self) -> TorAction {
        TorAction::ALL
            .get(self.selected.index())
            .copied()
            .unwrap_or(TorAction::Restart)
    }
}

pub fn render(page: &TorPage, status: &RuntimeStatus) -> String {
    let mut out = String::with_capacity(1_024);
    ui::push_header(&mut out, "RustHost Menu / Tor");
    out.push_str("\r\n");
    let _ = writeln!(out, "Status: {}\r", phase_label(status.tor));
    let onion = status
        .onion_address
        .clone()
        .unwrap_or_else(|| ui::dim("unavailable"));
    let _ = writeln!(out, "Onion:  {onion}\r");
    if let TorPhase::Failed(failure) = status.tor {
        let _ = writeln!(out, "{}\r", failure.action());
    }
    out.push_str("\r\n");
    let _ = writeln!(out, "{}\r", ui::bold("Actions"));
    out.push_str("\r\n");
    for action in TorAction::ALL {
        let marker = if action == page.selected_action() {
            ui::bold(">")
        } else {
            " ".to_owned()
        };
        let _ = writeln!(out, "{marker} {}\r", action.label());
    }
    if page.show_details {
        out.push_str("\r\n");
        let _ = writeln!(out, "{}\r", explain(status.tor));
    }
    if let Some(message) = &page.status {
        out.push_str("\r\n");
        let _ = writeln!(out, "{}\r", ui::dim(message));
    }
    out.push_str("\r\n");
    ui::push_controls_footer(&mut out, "[↑↓/jk] Navigate  [Enter] Select  [Esc] Back");
    out
}

pub fn phase_label(phase: TorPhase) -> String {
    let text = phase.to_string();
    match phase {
        TorPhase::Ready => ui::green(&text),
        TorPhase::Failed(_) => ui::red(&text),
        TorPhase::Disabled | TorPhase::Stopped => ui::dim(&text),
        TorPhase::Starting
        | TorPhase::Reconnecting
        | TorPhase::RetryScheduled {
            attempt: _,
            limit: _,
            delay: _,
        }
        | TorPhase::Draining => ui::yellow(&text),
    }
}

const fn explain(phase: TorPhase) -> &'static str {
    match phase {
        TorPhase::Disabled => "Tor is turned off in settings.toml.",
        TorPhase::Starting => {
            "RustHost is connecting to the Tor network. The first run downloads directory data and can take a minute."
        }
        TorPhase::Ready => {
            "The onion service is forwarding to the local site. A new address can take a few minutes to become reachable."
        }
        TorPhase::Reconnecting
        | TorPhase::RetryScheduled {
            attempt: _,
            limit: _,
            delay: _,
        } => {
            "The connection to Tor ended. RustHost retries by itself and keeps the same onion address."
        }
        TorPhase::Draining => "Active onion connections are finishing before shutdown.",
        TorPhase::Stopped => "The onion service has stopped.",
        TorPhase::Failed(_) => {
            "RustHost will not retry until it is restarted. The website itself is unaffected."
        }
    }
}
