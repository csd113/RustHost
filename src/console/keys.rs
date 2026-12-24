//! What each key means on each screen.

use super::{
    pages::{Page, tor::TorAction},
    reports::ReportRequest,
    state::{ConsoleState, Screen},
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyEvent {
    Help,
    Menu,
    CopyDiagnostics,
    Reload,
    ClearStatus,
    RunDoctorDeep,
    Open,
    ToggleLogs,
    NavigateUp,
    NavigateDown,
    OpenSelected,
    Back,
    /// Q — ask before quitting.
    Quit,
    /// Y — confirm the quit prompt.
    Confirm,
    /// N — cancel the quit prompt.
    Cancel,
    /// Ctrl+C — quit without asking.
    ForceQuit,
    Other,
}

/// Work the event loop must do after a key changed the screen.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Action {
    None,
    Quit,
    ReloadSite,
    OpenBrowser,
    Collect(ReportRequest),
}

impl ConsoleState {
    /// Apply one key. Never blocks: slow work is returned as an [`Action`].
    pub fn handle_key(&mut self, key: KeyEvent, onion: Option<&str>) -> Action {
        if self.screen == Screen::ShuttingDown {
            return Action::None;
        }
        match key {
            KeyEvent::ForceQuit => return Action::Quit,
            KeyEvent::Open => return Action::OpenBrowser,
            _ => {}
        }
        if let Screen::Page(page) = self.screen
            && let Some(action) = self.handle_page_key(page, key, onion)
        {
            return action;
        }
        self.handle_global_key(key)
    }

    fn handle_global_key(&mut self, key: KeyEvent) -> Action {
        match key {
            KeyEvent::Quit if matches!(self.screen, Screen::Dashboard | Screen::Menu) => {
                self.screen = Screen::ConfirmQuit;
            }
            KeyEvent::Back => {
                self.screen = match self.screen {
                    Screen::Page(_) => Screen::Menu,
                    Screen::Dashboard => Screen::ConfirmQuit,
                    _ => Screen::Dashboard,
                };
            }
            KeyEvent::Menu if self.screen == Screen::Dashboard => self.screen = Screen::Menu,
            KeyEvent::NavigateUp if self.screen == Screen::Menu => self.menu.up(Page::ALL.len()),
            KeyEvent::NavigateDown if self.screen == Screen::Menu => {
                self.menu.down(Page::ALL.len());
            }
            KeyEvent::OpenSelected if self.screen == Screen::Menu => {
                return self.open(self.selected_page());
            }
            KeyEvent::Confirm if self.screen == Screen::ConfirmQuit => return Action::Quit,
            KeyEvent::Cancel | KeyEvent::Other if self.screen == Screen::ConfirmQuit => {
                self.screen = Screen::Dashboard;
            }
            KeyEvent::Other if self.screen == Screen::Help => self.screen = Screen::Dashboard,
            KeyEvent::Help => {
                self.screen = if self.screen == Screen::Help {
                    Screen::Dashboard
                } else {
                    Screen::Help
                };
            }
            KeyEvent::ToggleLogs => {
                self.screen = if self.screen == Screen::Logs {
                    Screen::Dashboard
                } else {
                    Screen::Logs
                };
            }
            KeyEvent::Reload => return Action::ReloadSite,
            _ => {}
        }
        Action::None
    }

    /// Show `page`, collecting its report if there is none yet.
    pub fn open(&mut self, page: Page) -> Action {
        self.screen = match page {
            Page::Home => Screen::Dashboard,
            Page::Logs => Screen::Logs,
            page => Screen::Page(page),
        };
        let missing = match page {
            Page::Doctor => self.doctor.report.is_none(),
            Page::Diagnostics => self.diagnostics.report.is_none(),
            Page::Network => self.network.is_none(),
            Page::Site => self.site.report.is_none(),
            Page::Settings => self.settings.favicon.is_none(),
            Page::Home | Page::Logs | Page::Tor | Page::Help => false,
        };
        ReportRequest::for_page(page)
            .filter(|_| missing)
            .map_or(Action::None, Action::Collect)
    }

    /// `None` means the page does not use this key.
    fn handle_page_key(
        &mut self,
        page: Page,
        key: KeyEvent,
        onion: Option<&str>,
    ) -> Option<Action> {
        if key == KeyEvent::Reload {
            // Pages without a report have nothing to refresh, and [R] there
            // must not reload the site behind the operator's back.
            return Some(
                ReportRequest::for_page(page).map_or(Action::None, |request| {
                    if page == Page::Diagnostics {
                        self.diagnostics.status = Some("Refreshing…".to_owned());
                    }
                    Action::Collect(request)
                }),
            );
        }
        match (page, key) {
            (Page::Doctor, KeyEvent::NavigateUp) => self.doctor.up(),
            (Page::Doctor, KeyEvent::NavigateDown) => self.doctor.down(),
            (Page::Doctor, KeyEvent::OpenSelected) => self.doctor.toggle_section(),
            (Page::Doctor, KeyEvent::RunDoctorDeep) => {
                return Some(Action::Collect(ReportRequest::DeepDoctor));
            }
            (Page::Diagnostics, KeyEvent::CopyDiagnostics) => {
                self.diagnostics.status = Some(
                    "Clipboard support unavailable; select and copy the diagnostics text."
                        .to_owned(),
                );
            }
            (Page::Diagnostics, KeyEvent::ClearStatus) => self.diagnostics.status = None,
            (Page::Tor, KeyEvent::NavigateUp) => self.tor.selected.up(TorAction::ALL.len()),
            (Page::Tor, KeyEvent::NavigateDown) => self.tor.selected.down(TorAction::ALL.len()),
            (Page::Tor, KeyEvent::OpenSelected) => return Some(self.run_tor_action(onion)),
            (Page::Site, KeyEvent::NavigateUp) => self.site.viewport.up(),
            (Page::Site, KeyEvent::NavigateDown) => self.site.viewport.down(),
            (Page::Settings, KeyEvent::NavigateUp) => self.settings.viewport.up(),
            (Page::Settings, KeyEvent::NavigateDown) => self.settings.viewport.down(),
            (Page::Settings, KeyEvent::CopyDiagnostics) => {
                return Some(Action::Collect(ReportRequest::SettingsDiagnostics));
            }
            (Page::Help, KeyEvent::NavigateUp) => self.help.up(),
            (Page::Help, KeyEvent::NavigateDown) => self.help.down(),
            (Page::Help, KeyEvent::OpenSelected) => self.help.open_selected(),
            _ => return None,
        }
        Some(Action::None)
    }

    fn run_tor_action(&mut self, onion: Option<&str>) -> Action {
        match self.tor.selected_action() {
            TorAction::Restart => {
                self.tor.status = Some("Restart Tor: not supported yet".to_owned());
            }
            TorAction::CopyOnion => {
                self.tor.status = Some(onion.map_or_else(
                    || "No onion address is available to copy.".to_owned(),
                    |onion| {
                        format!(
                            "Clipboard support unavailable; onion address remains visible: {onion}"
                        )
                    },
                ));
            }
            TorAction::Diagnostics => {
                self.screen = Screen::Page(Page::Diagnostics);
                return Action::Collect(ReportRequest::Diagnostics);
            }
            TorAction::Explain => self.tor.show_details = true,
            TorAction::Back => self.screen = Screen::Menu,
        }
        Action::None
    }
}
