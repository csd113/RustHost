//! The administration page in the browser: where it is, and a way back in for
//! somebody who cannot sign in any more.

use std::{fmt::Write as _, sync::Arc};

use tokio_util::sync::CancellationToken;

use crate::{
    console::{
        ConsoleHandle,
        keys::{Action, KeyEvent},
        ui,
    },
    management::{AdminView, Management, Request, Response, text},
};

#[derive(Default)]
pub struct AdminPage {
    /// `None` with `--serve`.
    pub view: Option<AdminView>,
    is_asking: bool,
    message: Option<String>,
}

impl AdminPage {
    /// `None` means the page does not use this key.
    pub fn handle_key(&mut self, key: KeyEvent) -> Option<Action> {
        if self.is_asking {
            self.is_asking = false;
            return Some(if key == KeyEvent::Confirm {
                self.message = None;
                Action::ManageAdmin(Request::ResetLogin)
            } else {
                Action::None
            });
        }
        if key == KeyEvent::Char('x') && self.view.is_some() {
            self.is_asking = true;
            return Some(Action::None);
        }
        // It must not reload the site.
        (key == KeyEvent::Reload).then_some(Action::None)
    }
}

/// Carry out a request of this page and show the answer.
pub fn run(console: &ConsoleHandle, management: Option<&Management>, request: Request) {
    let Some(management) = management.cloned() else {
        return;
    };
    let console = console.clone();
    tokio::spawn(async move {
        let quiet = Arc::new(|_, _| {});
        let answer = management
            .handle(request, quiet, CancellationToken::new())
            .await;
        console.update(|state| {
            state.admin.message = Some(match answer {
                Ok(_) => "Done. Everybody was signed out.".to_owned(),
                Err(error) => text::printable(&error.message),
            });
        });
        load(&console, &management).await;
    });
}

pub async fn load(console: &ConsoleHandle, management: &Management) {
    let quiet = Arc::new(|_, _| {});
    let answer = management.handle(Request::Admin, quiet, CancellationToken::new());
    if let Ok(Response::Admin(view)) = answer.await {
        console.update(|state| state.admin.view = Some(view));
    }
}

pub fn render(page: &AdminPage) -> String {
    let mut out = String::with_capacity(1_024);
    ui::push_header(&mut out, "RustHost Menu / Administration");
    out.push_str("\r\n");
    let controls = match &page.view {
        _ if page.is_asking => {
            out.push_str(
                "Return to username admin and password admin, and sign everybody out?\r\n\
                 They work at 127.0.0.1 on this computer only. If [admin] bind is another\r\n\
                 address, nobody can sign in until you choose others:\r\n    \
                 rusthost-engine admin set-login <username>\r\n",
            );
            "[Y] Yes, reset the sign-in  [N] No"
        }
        Some(view) => {
            for line in text::printable(&text::admin(view)).lines() {
                let _ = writeln!(out, "{line}\r");
            }
            out.push_str(
                "\r\nThe page is separate from your site and is never reachable through it.\r\n",
            );
            // It answers only on this computer if it has no HTTPS.
            let local = view
                .url
                .as_deref()
                .and_then(|url| url.strip_prefix("http://"));
            if let Some((_, port)) = local.and_then(|address| address.rsplit_once(':')) {
                let _ = writeln!(
                    out,
                    "To manage a server from elsewhere, use an SSH tunnel:\r\n    \
                     ssh -L {port}:127.0.0.1:{port} you@server\r"
                );
            }
            "[X] Reset the sign-in  [Esc] Back"
        }
        None => {
            out.push_str("The administration page is not available with --serve.\r\n");
            "[Esc] Back"
        }
    };
    out.push_str("\r\n");
    if let Some(message) = &page.message {
        let _ = writeln!(out, "{}\r", ui::yellow(message));
    }
    ui::push_controls_footer(&mut out, controls);
    out
}
