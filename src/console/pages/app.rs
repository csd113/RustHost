//! The application in the site folder: its state, its preview and the
//! questions that activate or cancel it.

use std::{fmt::Write as _, sync::Arc};

use tokio_util::sync::CancellationToken;

use crate::{
    console::{
        ConsoleHandle,
        keys::{Action, KeyEvent},
        ui,
        viewport::Viewport,
    },
    management::{AppPlan, AppView, Management, Request, Response, SiteState, app_text, text},
};

#[derive(Default)]
enum Question {
    #[default]
    None,
    Approve(Box<AppPlan>),
    Cancel,
    /// Private files would become public.
    Publish,
}

#[derive(Default)]
pub struct AppPage {
    /// `None` until the plugins have been checked, and with `--serve`.
    pub view: Option<AppView>,
    question: Question,
    busy: bool,
    message: Option<String>,
    viewport: Viewport,
}

impl AppPage {
    /// `None` means the page does not use this key.
    pub fn handle_key(&mut self, key: KeyEvent) -> Option<Action> {
        match key {
            KeyEvent::NavigateUp => {
                self.viewport.up();
                return Some(Action::None);
            }
            KeyEvent::NavigateDown => {
                self.viewport.down();
                return Some(Action::None);
            }
            _ if self.busy => return (key != KeyEvent::Back).then_some(Action::None),
            _ => {}
        }
        if !matches!(self.question, Question::None) {
            return match key {
                KeyEvent::Confirm => Some(self.confirm()),
                KeyEvent::Cancel | KeyEvent::Back => {
                    self.ask(Question::None);
                    Some(Action::None)
                }
                _ => Some(Action::None),
            };
        }
        let state = self.view.as_ref().map(|view| view.state);
        match (key, state) {
            (KeyEvent::Char('a'), Some(_)) => Some(self.start(Request::PreviewApp)),
            (KeyEvent::Char('c'), Some(state)) if state != SiteState::Static => {
                self.ask(Question::Cancel);
                Some(Action::None)
            }
            (KeyEvent::Reload, Some(state)) if state != SiteState::Static => {
                Some(self.start(Request::ReloadApp))
            }
            // It must not reload the site behind the operator's back.
            (KeyEvent::Reload, _) => Some(Action::None),
            _ => None,
        }
    }

    fn ask(&mut self, question: Question) {
        self.question = question;
        self.message = None;
        self.viewport = Viewport::default();
    }

    fn start(&mut self, request: Request) -> Action {
        self.ask(Question::None);
        self.busy = true;
        Action::ManageApp(request)
    }

    fn confirm(&mut self) -> Action {
        match std::mem::take(&mut self.question) {
            Question::None => Action::None,
            Question::Approve(plan) if plan.problems.is_empty() => {
                self.start(Request::ApproveApp {
                    plan: plan.plan,
                    without: Vec::new(),
                })
            }
            Question::Approve(plan) => {
                self.question = Question::Approve(plan);
                Action::None
            }
            Question::Cancel => {
                self.ask(Question::Publish);
                Action::None
            }
            Question::Publish => self.start(Request::CancelApp {
                publish_files: true,
            }),
        }
    }
}

/// Carry out a request of this page and show the answer.
pub fn run(console: &ConsoleHandle, management: Option<&Management>, request: Request) {
    let Some(management) = management.cloned() else {
        console.update(|state| {
            state.app.busy = false;
            state.app.message = Some("Applications are not available with --serve.".to_owned());
        });
        return;
    };
    let console = console.clone();
    tokio::spawn(async move {
        let quiet = Arc::new(|_, _| {});
        let answer = management
            .handle(request, quiet, CancellationToken::new())
            .await;
        console.update(|state| {
            let page = &mut state.app;
            page.busy = false;
            match answer {
                Ok(Response::AppPlan(plan)) => page.ask(Question::Approve(plan)),
                Ok(_) => page.message = Some("Done.".to_owned()),
                Err(error) => page.message = Some(text::printable(&error.message)),
            }
        });
        load(&console, &management).await;
    });
}

pub async fn load(console: &ConsoleHandle, management: &Management) {
    let quiet = Arc::new(|_, _| {});
    let answer = management.handle(Request::App, quiet, CancellationToken::new());
    if let Ok(Response::App(view)) = answer.await {
        console.update(|state| state.app.view = Some(view));
    }
}

pub fn render(page: &mut AppPage, size: (u16, u16)) -> String {
    let mut body = String::with_capacity(1_024);
    ui::push_header(&mut body, "RustHost Menu / Application");
    body.push('\n');
    let controls = match (&page.question, &page.view) {
        (Question::Approve(plan), _) => {
            body.push_str(&text::printable(&app_text::plan(plan)));
            if plan.problems.is_empty() {
                "[Y] Allow this and start it  [N] Not now  [↑↓/jk] Scroll"
            } else {
                "[N] Back  [↑↓/jk] Scroll"
            }
        }
        (Question::Cancel, _) => {
            body.push_str(app_text::CANCEL_QUESTION);
            "[Y] Yes  [N] No"
        }
        (Question::Publish, _) => {
            body.push_str(app_text::PUBLISH_QUESTION);
            "[Y] Yes, make them public  [N] No"
        }
        (Question::None, Some(view)) => {
            body.push_str(&text::printable(&app_text::view(view)));
            body.push_str("\nSettings and secrets: rusthost-engine app settings\n");
            if view.state == SiteState::Static {
                "[A] Close the site and check its application  [Esc] Back"
            } else {
                "[A] Check and approve  [R] Reload  [C] Return to a static site  [Esc] Back"
            }
        }
        (Question::None, None) => {
            body.push_str("The state of the application is not known yet.\n");
            "[Esc] Back"
        }
    };
    let mut footer = String::new();
    if page.busy {
        let _ = writeln!(footer, "{}", ui::dim("Working…"));
    } else if let Some(message) = &page.message {
        let _ = writeln!(footer, "{}", ui::yellow(message.trim_end()));
    }
    ui::push_controls_footer(&mut footer, controls);
    page.viewport.compose(&body, &footer, size)
}
