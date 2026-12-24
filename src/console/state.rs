//! What the console is showing. Services never read or write this.

use std::time::{Duration, Instant};

use super::{
    pages::{
        Page, doctor::DoctorPage, help::HelpPage, settings::SettingsPage, site::SitePage,
        tor::TorPage,
    },
    reports::Report,
};
use crate::diagnostics::network::NetworkReport;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum Screen {
    #[default]
    Dashboard,
    Menu,
    Page(Page),
    Logs,
    Help,
    ConfirmQuit,
    ShuttingDown,
}

/// A wrapping selection in a list whose length the caller knows.
#[derive(Debug, Clone, Copy, Default)]
pub struct Selection(usize);

impl Selection {
    pub const fn index(self) -> usize {
        self.0
    }

    pub const fn up(&mut self, len: usize) {
        self.0 = match self.0.checked_sub(1) {
            Some(previous) => previous,
            None => len.saturating_sub(1),
        };
    }

    pub const fn down(&mut self, len: usize) {
        self.0 = if self.0.saturating_add(1) < len {
            self.0.saturating_add(1)
        } else {
            0
        };
    }

    /// Keep the selection valid after the list shrank.
    pub const fn clamp(&mut self, len: usize) {
        if self.0 >= len {
            self.0 = len.saturating_sub(1);
        }
    }
}

#[derive(Default)]
pub struct DiagnosticsPage {
    pub report: Option<String>,
    pub status: Option<String>,
}

#[derive(Default)]
pub struct ConsoleState {
    pub screen: Screen,
    /// Short operator-facing line on the dashboard.
    pub message: Option<StatusMessage>,
    pub menu: Selection,
    pub doctor: DoctorPage,
    pub diagnostics: DiagnosticsPage,
    pub tor: TorPage,
    pub network: Option<NetworkReport>,
    pub site: SitePage,
    pub settings: SettingsPage,
    pub help: HelpPage,
}

impl ConsoleState {
    pub fn selected_page(&self) -> Page {
        Page::ALL
            .get(self.menu.index())
            .copied()
            .unwrap_or(Page::Home)
    }

    pub fn visible_message(&self) -> Option<&str> {
        self.message.as_ref().and_then(StatusMessage::visible)
    }

    /// Store a finished report. It never changes the screen: the operator may
    /// have moved on while it was collected.
    pub fn apply_report(&mut self, report: Report) {
        match report {
            Report::Doctor(report) => self.doctor.set_report(report),
            Report::Diagnostics(text) => {
                if self.diagnostics.report.replace(text).is_some() {
                    self.diagnostics.status = Some("Diagnostics refreshed.".to_owned());
                }
            }
            Report::Network(report) => self.network = Some(report),
            Report::Site(report) => self.site.set_report(report),
            Report::Settings { favicon } => self.settings.favicon = Some(favicon),
            Report::SettingsDiagnostics(text) => self.settings.set_diagnostics(text),
        }
    }
}

#[derive(Debug, Clone)]
pub struct StatusMessage {
    text: String,
    expires_at: Option<Instant>,
}

impl StatusMessage {
    pub const fn persistent(text: String) -> Self {
        Self {
            text,
            expires_at: None,
        }
    }

    pub fn temporary(text: String, duration: Duration) -> Self {
        Self {
            text,
            expires_at: Instant::now().checked_add(duration),
        }
    }

    pub fn visible(&self) -> Option<&str> {
        self.expires_at
            .is_none_or(|deadline| Instant::now() < deadline)
            .then_some(self.text.as_str())
    }
}
