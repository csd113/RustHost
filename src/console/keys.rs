//! What each key means on each screen.

use crate::management::{Request, tor_install_request};

use super::{
    pages::{Page, app::Job},
    reports::ReportRequest,
    state::{ConsoleState, Screen},
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyEvent {
    Help,
    Menu,
    Reload,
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
    /// Any other character, or every character while text is typed.
    Char(char),
    Erase,
    Other,
}

impl KeyEvent {
    /// The command a letter stands for outside of text fields.
    const fn command(self) -> Self {
        let Self::Char(c) = self else {
            return self;
        };
        match c.to_ascii_lowercase() {
            'h' => Self::Help,
            'm' => Self::Menu,
            'r' => Self::Reload,
            'o' => Self::Open,
            'l' => Self::ToggleLogs,
            'k' => Self::NavigateUp,
            'j' => Self::NavigateDown,
            'q' => Self::Quit,
            'y' => Self::Confirm,
            'n' => Self::Cancel,
            c => Self::Char(c),
        }
    }

    /// A key without a meaning of its own, which only closes a screen.
    const fn is_other(self) -> bool {
        matches!(self, Self::Other | Self::Char(_) | Self::Erase)
    }
}

/// Work the event loop must do after a key changed the screen.
#[derive(Clone)]
pub enum Action {
    None,
    Quit,
    ReloadSite,
    OpenBrowser,
    Collect(ReportRequest),
    /// Ask the management service. The page shows the answer.
    Manage(Request),
    /// The same for the page of the application.
    ManageApp(Job),
    /// The same for the account of the administration page.
    ManageAdmin(Request),
}

impl ConsoleState {
    /// Apply one key. Never blocks: slow work is returned as an [`Action`].
    pub fn handle_key(&mut self, key: KeyEvent) -> Action {
        if self.screen == Screen::ShuttingDown {
            return Action::None;
        }
        if key != KeyEvent::ForceQuit
            && self.screen == Screen::Page(Page::Plugins)
            && self.plugins.is_typing()
        {
            return self.plugins.type_key(key);
        }
        if key != KeyEvent::ForceQuit
            && self.screen == Screen::Page(Page::App)
            && self.app.is_typing()
        {
            return self.app.type_key(key);
        }
        let key = key.command();
        match key {
            KeyEvent::ForceQuit => return Action::Quit,
            KeyEvent::Open => return Action::OpenBrowser,
            _ => {}
        }
        if let Screen::Page(page) = self.screen
            && let Some(action) = self.handle_page_key(page, key)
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
            key if self.screen == Screen::ConfirmQuit
                && (key == KeyEvent::Cancel || key.is_other()) =>
            {
                self.screen = Screen::Dashboard;
            }
            key if self.screen == Screen::Help && key.is_other() => {
                self.screen = Screen::Dashboard;
            }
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
        if page == Page::Plugins {
            return self.plugins.refresh();
        }
        let missing = match page {
            Page::Doctor => self.doctor.report.is_none(),
            Page::Network => self.network.is_none(),
            Page::Site => self.site.report.is_none(),
            Page::Settings => self.settings.favicon.is_none(),
            Page::Home
            | Page::Logs
            | Page::App
            | Page::Tor
            | Page::Plugins
            | Page::Admin
            | Page::Help => false,
        };
        ReportRequest::for_page(page)
            .filter(|_| missing)
            .map_or(Action::None, Action::Collect)
    }

    /// `None` means the page does not use this key.
    fn handle_page_key(&mut self, page: Page, key: KeyEvent) -> Option<Action> {
        if page == Page::Plugins {
            return self.plugins.handle_key(key);
        }
        if page == Page::App {
            return self.app.handle_key(key);
        }
        if page == Page::Admin {
            return self.admin.handle_key(key);
        }
        if page == Page::Tor {
            return self.handle_tor_key(key);
        }
        if key == KeyEvent::Reload {
            // Pages without a report have nothing to refresh, and [R] there
            // must not reload the site behind the operator's back.
            return Some(ReportRequest::for_page(page).map_or(Action::None, Action::Collect));
        }
        match (page, key) {
            (Page::Doctor, KeyEvent::NavigateUp) => self.doctor.up(),
            (Page::Doctor, KeyEvent::NavigateDown) => self.doctor.down(),
            (Page::Doctor, KeyEvent::OpenSelected) => self.doctor.toggle_section(),
            (Page::Site, KeyEvent::NavigateUp) => self.site.viewport.up(),
            (Page::Site, KeyEvent::NavigateDown) => self.site.viewport.down(),
            (Page::Settings, KeyEvent::NavigateUp) => self.settings.viewport.up(),
            (Page::Settings, KeyEvent::NavigateDown) => self.settings.viewport.down(),
            (Page::Help, KeyEvent::NavigateUp) => self.help.up(),
            (Page::Help, KeyEvent::NavigateDown) => self.help.down(),
            (Page::Help, KeyEvent::OpenSelected) => self.help.open_selected(),
            _ => return None,
        }
        Some(Action::None)
    }

    fn handle_tor_key(&mut self, key: KeyEvent) -> Option<Action> {
        if self.plugins.is_asking() {
            return self.plugins.handle_key(key);
        }
        if key == KeyEvent::Cancel && self.plugins.cancel() {
            return Some(Action::None);
        }
        let is_offering = self.tor.is_offering();
        let installed = self.tor.installed();
        let installed = installed.map(|view| (view.plugin.clone(), view.enabled));
        match (key, installed) {
            (KeyEvent::NavigateUp, _) => self.tor.viewport.up(),
            (KeyEvent::NavigateDown, _) => self.tor.viewport.down(),
            (KeyEvent::Cancel | KeyEvent::Back, _) if self.tor.is_setup => {
                self.tor.is_setup = false;
                self.screen = Screen::Dashboard;
            }
            (KeyEvent::Confirm, None) if is_offering => return Some(self.prepare_tor()),
            (KeyEvent::Char('u'), Some(_)) => return Some(self.prepare_tor()),
            (KeyEvent::Char('e'), Some((id, true))) => {
                let confirmed = false;
                let request = Request::Disable { id, confirmed };
                return Some(self.plugins.start("Disabling", request));
            }
            (KeyEvent::Char('e'), Some((id, false))) => {
                return Some(self.plugins.start("Enabling", Request::Enable(id)));
            }
            (KeyEvent::Char('s'), Some((id, _))) => {
                return Some(self.plugins.start("Restarting", Request::Restart(id)));
            }
            (KeyEvent::OpenSelected, Some((id, _))) => {
                self.screen = Screen::Page(Page::Plugins);
                return Some(self.plugins.start("Loading", Request::Plugin(id)));
            }
            // It is current already, and must not reload the site.
            (KeyEvent::Reload, _) => {}
            _ => return None,
        }
        Some(Action::None)
    }

    /// The operator asked for it, so this may use the network. It ends with a
    /// question, not with an installation.
    fn prepare_tor(&mut self) -> Action {
        self.tor.is_setup = false;
        match tor_install_request() {
            Ok(request) => self
                .plugins
                .start("Looking for the newest version", Request::Prepare(request)),
            Err(error) => {
                self.plugins.explain(&error);
                Action::None
            }
        }
    }
}
