//! Tor hosting: the offer to install its plugin, and how it is doing.
//!
//! The first start opens this page once. Installing and everything after it is
//! done by the Plugins page, which also asks its questions on this one.

use std::{sync::Arc, time::Duration};

use tokio_util::sync::CancellationToken;

use crate::{
    console::{
        ConsoleHandle,
        pages::{Page, admin, app, plugins},
        state::{ConsoleState, Screen},
        ui,
        viewport::Viewport,
    },
    management::{Management, Request, Response, TorState, TorView, text},
};

/// The exact words of issue #68.
pub const OFFER: &str = "Install Arti plugin to enable Tor hosting (recommended)";

const ABOUT_OFFER: &str = "\
Your site is served over HTTP already, and stays that way. Tor hosting also
gives it a .onion address that works without a public server or domain.

This downloads and installs a separate program, the Arti plugin. It is not part
of RustHost, and it gets its own updates. Nothing is downloaded before you press
Y. RustHost then checks the official source for the newest compatible stable
version and shows what it may do before you decide.
";
const LATER: &str = "\
To do this later, open Tor in the menu or run: rusthost-engine tor install
Without a network, install a package file on the Plugins page.
";

const POLL_INTERVAL: Duration = Duration::from_secs(1);

#[derive(Default)]
pub struct TorPage {
    /// `None` until the plugins have been checked, and with `--serve`.
    pub view: Option<TorView>,
    /// The page was opened by the first start.
    pub is_setup: bool,
    pub viewport: Viewport,
}

impl TorPage {
    /// The plugin's description, if it is installed.
    pub fn installed(&self) -> Option<&TorView> {
        let view = self.view.as_ref()?;
        (view.state != TorState::NotInstalled).then_some(view)
    }

    /// Whether the page shows the offer. The first start need not wait: it knows
    /// that there is no plugin.
    pub const fn is_offering(&self) -> bool {
        match &self.view {
            Some(view) => matches!(view.state, TorState::NotInstalled),
            None => self.is_setup,
        }
    }
}

/// Keep the shown state current while anyone looks.
pub async fn follow(console: &ConsoleHandle, management: &Management) {
    loop {
        let screen = console.update(|state| state.screen);
        let is_home = matches!(screen, Screen::Dashboard | Screen::Page(Page::Home));
        // First, because it does not wait for the plugins.
        if is_home || screen == Screen::Page(Page::Admin) {
            admin::load(console, management).await;
        }
        if is_home || screen == Screen::Page(Page::Tor) {
            load(console, management).await;
        }
        if is_home || screen == Screen::Page(Page::App) {
            app::load(console, management).await;
        }
        tokio::time::sleep(POLL_INTERVAL).await;
    }
}

pub async fn load(console: &ConsoleHandle, management: &Management) {
    let quiet = Arc::new(|_, _| {});
    let answer = management.handle(Request::Tor, quiet, CancellationToken::new());
    if let Ok(Response::Tor(view)) = answer.await {
        console.update(|state| state.tor.view = Some(view));
    }
}

/// The page, or the question of the Plugins page that waits for an answer.
pub fn render(state: &mut ConsoleState, size: (u16, u16)) -> String {
    if state.plugins.is_asking() {
        return plugins::render(&mut state.plugins, size);
    }
    let page = &mut state.tor;
    let mut body = String::with_capacity(1_024);
    ui::push_header(
        &mut body,
        if page.is_setup {
            "Welcome to RustHost / Setup"
        } else {
            "RustHost Menu / Tor"
        },
    );
    body.push('\n');
    let controls = if page.is_offering() {
        body.push_str(&ui::bold(OFFER));
        body.push_str("\n\n");
        body.push_str(ABOUT_OFFER);
        body.push('\n');
        body.push_str(LATER);
        if page.is_setup {
            "[Y] Download and show it  [N] Skip"
        } else {
            "[Y] Download and show it  [Esc] Back"
        }
    } else if let Some(view) = &page.view {
        body.push_str(&text::printable(&text::tor(view)));
        "[E] Enable/disable  [S] Restart  [U] Look for an update\n\
         [Enter] Settings, details and removal  [Esc] Back"
    } else {
        body.push_str("The state of the plugins is not known yet.\n");
        "[Esc] Back"
    };
    page.viewport
        .compose(&body, &state.plugins.footer(controls), size)
}

#[cfg(test)]
#[path = "../../../tests/unit/console/tor.rs"]
mod tests;
