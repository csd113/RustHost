//! The menu and its pages. Rendering formats state only; it does no I/O.

pub mod admin;
pub mod app;
pub mod doctor;
pub mod help;
pub mod network;
pub mod plugins;
pub mod settings;
pub mod site;
pub mod tor;

use std::{fmt::Write as _, sync::OnceLock, time::Instant};

use super::{keys::KeyEvent, ui};
use crate::management::SettingView;

/// A text field whose purpose is specific to the page that opened it.
struct Entry<P> {
    purpose: P,
    prompt: String,
    text: String,
}

impl<P> Entry<P> {
    fn setting(setting: &SettingView, purpose: P) -> Self {
        let prompt = if setting.accepts.is_empty() {
            setting.key.clone()
        } else {
            format!("{} ({})", setting.key, setting.accepts)
        };
        let text = if setting.secret {
            String::new()
        } else {
            setting.value.clone()
        };
        Self {
            purpose,
            prompt,
            text,
        }
    }

    /// Edit in place, discard on Escape, and return the entry only on Enter.
    fn handle_key(active: &mut Option<Self>, key: KeyEvent) -> Option<Self> {
        let entry = active.as_mut()?;
        match key {
            KeyEvent::Char(c) => entry.text.push(c),
            KeyEvent::Erase => {
                entry.text.pop();
            }
            KeyEvent::Back => *active = None,
            KeyEvent::OpenSelected => return active.take(),
            _ => {}
        }
        None
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Page {
    Home,
    Logs,
    Doctor,
    Network,
    Site,
    Settings,
    App,
    Tor,
    Plugins,
    Admin,
    Help,
}

impl Page {
    pub const ALL: [Self; 11] = [
        Self::Home,
        Self::Logs,
        Self::Doctor,
        Self::Network,
        Self::Site,
        Self::Settings,
        Self::App,
        Self::Tor,
        Self::Plugins,
        Self::Admin,
        Self::Help,
    ];

    const fn label(self) -> &'static str {
        match self {
            Self::Home => "Home",
            Self::Logs => "Logs",
            Self::Doctor => "Doctor",
            Self::Network => "Network",
            Self::Site => "Site",
            Self::Settings => "Settings",
            Self::App => "Application",
            Self::Tor => "Tor",
            Self::Plugins => "Plugins",
            Self::Admin => "Administration",
            Self::Help => "Help",
        }
    }

    const fn description(self) -> &'static str {
        match self {
            Self::Home => "Return to the main RustHost dashboard.",
            Self::Logs => "Inspect recent RustHost log output.",
            Self::Doctor => "Check config, paths, ports, TLS, favicon, and runtime safety.",
            Self::Network => "Inspect bind addresses, ports, HTTPS, and local reachability.",
            Self::Site => "Inspect the active site and the files a reload would pick up.",
            Self::Settings => "Review runtime settings and configuration choices.",
            Self::App => "Install, approve, update or remove the application of this site.",
            Self::Tor => "Publish the site as an onion service, with the optional Arti plugin.",
            Self::Plugins => "Install, update, configure and switch plugins.",
            Self::Admin => "Find the administration page for your browser, or reset its sign-in.",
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

/// Blink the selection from a monotonic clock, unaffected by time changes.
fn pulse_visible() -> bool {
    static EPOCH: OnceLock<Instant> = OnceLock::new();
    let epoch = *EPOCH.get_or_init(Instant::now);
    (epoch.elapsed().as_millis() / 700).is_multiple_of(2)
}

#[cfg(test)]
#[path = "../../../tests/unit/console/pages.rs"]
mod tests;
