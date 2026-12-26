//! The application of this site: its state, its packages, its preview and the
//! questions that install, activate, replace or remove it.

mod review;
mod settings;

use review::Review;
use std::{fmt::Write as _, path::PathBuf, sync::Arc};

use rusthost_package::id::PackageId;
use tokio_util::sync::CancellationToken;

use crate::{
    console::{
        ConsoleHandle,
        keys::{Action, KeyEvent},
        state::Selection,
        ui,
        viewport::Viewport,
    },
    management::{
        AppPackageRequest, AppView, CallError, ChangeKind, KeptData, Management, ProgressSink,
        Protected, Request, Response, SettingChange, SettingView, SiteState, app_text,
        packages::{self, Inspected, PackagesConfig},
        text,
    },
    plugins::install::blocking,
};

#[derive(Default)]
enum Question {
    #[default]
    None,
    Approve(Review),
    Settings(Vec<SettingView>),
    Reset(String, Box<Request>),
    Cancel,
    /// Private files would become public.
    Publish,
    /// Only to read.
    Report(String),
}

/// What the page may start.
#[derive(Clone)]
pub enum Job {
    Ask(Request),
    /// Pack the application in the first folder into the second.
    Build(PathBuf, PathBuf),
    /// Check a package file, or the folder of an application.
    Check(PathBuf),
}

enum Answer {
    Service(Box<Response>),
    /// About a package. Nothing was changed.
    Report(String),
}

/// What Enter does with the text being typed.
enum Purpose {
    /// The folder of an application to pack.
    Source,
    /// Where its package goes.
    Destination(PathBuf),
    Check,
    Package(ChangeKind),
    /// The full public key of the publisher that nobody has trusted yet.
    PublisherKey(AppPackageRequest),
    /// The ID of the application whose data is deleted.
    DeletedId,
    /// The administrator password, for exactly this action.
    Password(Protected),
    Setting(String),
    Secret(String),
}

struct Entry {
    purpose: Purpose,
    prompt: String,
    text: String,
}

#[derive(Default)]
pub struct AppPage {
    /// `None` until the plugins have been checked, and with `--serve`.
    pub view: Option<AppView>,
    /// What removed applications left behind.
    kept: Vec<KeptData>,
    question: Question,
    setting: Selection,
    entry: Option<Entry>,
    /// The package that is being checked.
    checked: Option<AppPackageRequest>,
    /// What is running, in words. Only one action runs at a time.
    busy: Option<String>,
    /// Ends the running action, if that changes nothing.
    cancel: Option<CancellationToken>,
    message: Option<String>,
    viewport: Viewport,
}

impl AppPage {
    pub const fn is_typing(&self) -> bool {
        self.entry.is_some()
    }

    /// `None` means the page does not use this key.
    pub fn handle_key(&mut self, key: KeyEvent) -> Option<Action> {
        if self.busy.is_none() && matches!(self.question, Question::Settings(_)) {
            return Some(self.settings_key(key));
        }
        match key {
            KeyEvent::NavigateUp => {
                self.viewport.up();
                return Some(Action::None);
            }
            KeyEvent::NavigateDown => {
                self.viewport.down();
                return Some(Action::None);
            }
            _ if self.busy.is_some() => {
                if key == KeyEvent::Cancel
                    && let Some(cancel) = &self.cancel
                {
                    cancel.cancel();
                }
                return (key != KeyEvent::Back).then_some(Action::None);
            }
            _ => {}
        }
        if !matches!(self.question, Question::None) {
            return match key {
                KeyEvent::OpenSelected if matches!(self.question, Question::Report(_)) => {
                    Some(self.decline())
                }
                KeyEvent::Confirm => Some(self.confirm()),
                KeyEvent::Cancel | KeyEvent::Back => Some(self.decline()),
                _ => {
                    if let Question::Approve(review) = &mut self.question {
                        review.choose(key);
                    }
                    Some(Action::None)
                }
            };
        }
        let state = self.view.as_ref().map(|view| view.state);
        let is_installed = matches!(state, Some(SiteState::Active | SiteState::Unavailable));
        let is_package = self.view.as_ref().is_some_and(is_from_package);
        match (key, state) {
            (KeyEvent::Char('a'), Some(_)) => return Some(self.start(Request::PreviewApp)),
            (KeyEvent::Char('s'), Some(current))
                if !current.is_static() || current == SiteState::AwaitingApproval =>
            {
                self.setting = Selection::default();
                return Some(self.start(Request::AppSettings));
            }
            (KeyEvent::Char('c'), Some(SiteState::AwaitingApproval)) => {
                let publish_files = false;
                return Some(self.start(Request::CancelApp { publish_files }));
            }
            // An installed package leaves only by its removal.
            (KeyEvent::Char('c'), Some(state)) if !state.is_static() && !is_package => {
                self.ask(Question::Cancel);
            }
            (KeyEvent::Reload, Some(state)) if !state.is_static() => {
                return Some(self.start(Request::ReloadApp));
            }
            // It must not reload the site behind the operator's back.
            (KeyEvent::Reload, _) => {}
            (KeyEvent::Char('i'), Some(SiteState::Empty)) => {
                self.type_path("Path of an .rha file", ChangeKind::Install);
            }
            (KeyEvent::Char('u'), _) if is_installed => {
                self.type_path("Path of the newer .rha file", ChangeKind::Update);
            }
            (KeyEvent::Char('g'), _) if is_installed => {
                self.type_path("Path of the older .rha file", ChangeKind::Downgrade);
            }
            (KeyEvent::Char('x'), _) if is_installed => {
                let id = self.view.as_ref()?.app.as_ref()?.id.clone();
                let prompt =
                    format!("Remove {id} and keep its data? Administrator password (not shown)");
                self.type_password(prompt, Protected::RemoveApp(id));
            }
            (KeyEvent::Char('b'), _) => self.type_text(
                Purpose::Source,
                "Folder of an application that is compiled already".to_owned(),
            ),
            (KeyEvent::Char('p'), _) => self.type_text(
                Purpose::Check,
                "Path of a package, or folder of an application".to_owned(),
            ),
            (KeyEvent::Char('d'), _) if !self.kept.is_empty() => self.type_text(
                Purpose::DeletedId,
                "Type the ID of the application whose data is deleted for good".to_owned(),
            ),
            _ => return None,
        }
        Some(Action::None)
    }

    fn type_text(&mut self, purpose: Purpose, prompt: String) {
        self.message = None;
        self.entry = Some(Entry {
            purpose,
            prompt,
            text: String::new(),
        });
    }

    fn type_path(&mut self, prompt: &str, kind: ChangeKind) {
        self.type_text(Purpose::Package(kind), prompt.to_owned());
    }

    fn type_password(&mut self, prompt: String, action: Protected) {
        self.type_text(Purpose::Password(action), prompt);
    }

    /// Handle a key while text is typed.
    pub fn type_key(&mut self, key: KeyEvent) -> Action {
        let Some(entry) = &mut self.entry else {
            return Action::None;
        };
        match key {
            KeyEvent::Char(c) => entry.text.push(c),
            KeyEvent::Erase => {
                entry.text.pop();
            }
            KeyEvent::Back => self.entry = None,
            KeyEvent::OpenSelected => {
                if let Some(entry) = self.entry.take() {
                    match self.submit(entry) {
                        Ok(action) => return action,
                        Err(error) => self.message = Some(error.to_string()),
                    }
                }
            }
            _ => {}
        }
        Action::None
    }

    fn submit(&mut self, entry: Entry) -> std::io::Result<Action> {
        let typed = entry.text;
        let path = || std::path::absolute(typed.trim());
        Ok(match entry.purpose {
            Purpose::Source => {
                self.type_text(
                    Purpose::Destination(path()?),
                    "Folder for the package".to_owned(),
                );
                Action::None
            }
            Purpose::Destination(folder) => self.start_job(Job::Build(folder, path()?)),
            Purpose::Check => self.start_job(Job::Check(path()?)),
            Purpose::Package(kind) => self.start(Request::PrepareApp(AppPackageRequest {
                file: path()?,
                kind,
                trust_key: None,
            })),
            Purpose::Setting(key) => {
                self.start(settings::change(SettingChange::Set { key, value: typed }))
            }
            Purpose::Secret(name) => self.start(Request::SetAppSecret {
                name,
                value: Some(typed),
            }),
            Purpose::PublisherKey(request) => match typed.trim().parse() {
                Ok(key) => self.start(Request::PrepareApp(AppPackageRequest {
                    trust_key: Some(key),
                    ..request
                })),
                Err(error) => {
                    self.message = Some(format!("This is not a public key: {error}"));
                    Action::None
                }
            },
            Purpose::DeletedId => {
                let typed: Option<PackageId> = typed.trim().parse().ok();
                let is_known = |id: &PackageId| self.kept.iter().any(|kept| kept.id == *id);
                if let Some(id) = typed.filter(is_known) {
                    let prompt = format!(
                        "Delete all data of {id}? This cannot be undone. Administrator password (not shown)"
                    );
                    self.type_password(prompt, Protected::DeleteAppData(id));
                } else {
                    self.message = Some("This is not one of them. Nothing was deleted.".into());
                }
                Action::None
            }
            Purpose::Password(action) => self.start(Request::Authorize {
                action,
                password: typed,
            }),
        })
    }

    fn ask(&mut self, question: Question) {
        self.question = question;
        self.message = None;
        self.viewport = Viewport::default();
    }

    fn start(&mut self, request: Request) -> Action {
        self.start_job(Job::Ask(request))
    }

    fn start_job(&mut self, job: Job) -> Action {
        if matches!(self.question, Question::Settings(_)) {
            self.message = None;
        } else {
            self.ask(Question::None);
        }
        self.busy = Some("Working".to_owned());
        self.checked = match &job {
            Job::Ask(Request::PrepareApp(package)) => Some(package.clone()),
            _ => None,
        };
        let is_harmless = self.checked.is_some() || !matches!(job, Job::Ask(_));
        self.cancel = is_harmless.then(CancellationToken::new);
        Action::ManageApp(job)
    }

    fn confirm(&mut self) -> Action {
        match std::mem::take(&mut self.question) {
            Question::None | Question::Report(_) | Question::Settings(_) => Action::None,
            Question::Reset(_, request) => self.start(*request),
            Question::Approve(review) if review.plan.problems.is_empty() => {
                self.start(review.approve())
            }
            Question::Approve(review) => {
                self.question = Question::Approve(review);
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

    /// A package that nobody wants is deleted. One that waits for a setting of a
    /// new application stays for a while.
    fn decline(&mut self) -> Action {
        let question = std::mem::take(&mut self.question);
        self.ask(Question::None);
        if matches!(question, Question::Reset(_, _)) {
            return self.start(Request::AppSettings);
        }
        if let Question::Approve(review) = question
            && let Some(package) = &review.plan.package
            && (review.plan.problems.is_empty() || package.kind != ChangeKind::Install)
        {
            return self.start(Request::DiscardApp {
                plan: review.plan.plan,
            });
        }
        Action::None
    }

    fn finish(&mut self, answer: Result<Answer, CallError>) {
        self.busy = None;
        self.cancel = None;
        let checked = self.checked.take();
        let answer = match answer {
            Ok(Answer::Report(report)) => return self.ask(Question::Report(report)),
            Ok(Answer::Service(response)) => Ok(*response),
            Err(error) => Err(error),
        };
        match answer {
            Ok(Response::AppPlan(plan)) => self.ask(Question::Approve(Review::new(plan))),
            Ok(Response::Settings(items)) => {
                self.setting.clamp(items.len());
                self.ask(Question::Settings(items));
            }
            Ok(Response::AppChanged(aside)) => {
                self.message = Some(text::printable(&app_text::changed(aside.as_ref())));
            }
            Ok(_) => self.message = Some("Done.".to_owned()),
            Err(error) => {
                if let Some(request) = checked
                    && request.trust_key.is_none()
                    && error.message.contains("unknown publisher")
                {
                    self.type_text(
                        Purpose::PublisherKey(request),
                        "Full public key, from the publisher directly".to_owned(),
                    );
                }
                self.message = Some(text::printable(&error.message));
            }
        }
    }

    fn controls(&self, view: &AppView) -> String {
        let mut keys = vec![match view.state {
            SiteState::Empty => "[I] Install a package",
            SiteState::Static => "[A] Close the site and check its application",
            SiteState::AwaitingApproval => "[A] Show and approve it  [C] Discard it",
            SiteState::Requested => "[A] Check and approve  [C] Return to a static site",
            SiteState::Active | SiteState::Unavailable if is_from_package(view) => {
                "[U] Update  [G] Downgrade  [X] Remove  [A] Check and approve  [R] Reload"
            }
            SiteState::Active | SiteState::Unavailable => {
                "[U] Update  [G] Downgrade  [X] Remove  [A] Check and approve\n\
                 [R] Reload  [C] Return to a static site"
            }
        }];
        if !view.state.is_static() || view.state == SiteState::AwaitingApproval {
            keys.push("[S] Settings and secrets");
        }
        if !self.kept.is_empty() {
            keys.push("[D] Delete data");
        }
        keys.push("\n[B] Build a package  [P] Check a package  [Esc] Back");
        keys.join("  ").replace("  \n", "\n")
    }
}

fn is_from_package(view: &AppView) -> bool {
    view.app.as_ref().is_some_and(|app| app.package.is_some())
}

/// Work on a package without the service, as `rusthost-engine package` does.
async fn work<T: Send + 'static>(
    limits: PackagesConfig,
    progress: ProgressSink,
    cancel: CancellationToken,
    job: impl FnOnce(&PackagesConfig, &ProgressSink, &CancellationToken) -> Result<T, CallError>
    + Send
    + 'static,
) -> Result<T, CallError> {
    blocking(move || job(&limits, &progress, &cancel)).await
}

async fn check(
    path: PathBuf,
    limits: PackagesConfig,
    progress: ProgressSink,
    cancel: CancellationToken,
) -> Result<String, CallError> {
    let found = work(limits, progress, cancel, move |limits, progress, cancel| {
        packages::inspect(&path, limits, progress, cancel)
    });
    Ok(match found.await? {
        Ok(Inspected::App(package)) => app_text::package(&package),
        Ok(Inspected::Plugin(package)) => format!("{}Valid.\n", text::package(&package)),
        Err(problems) => format!("This is not a valid package:\n{problems}\n"),
    })
}

/// Ask for `action` with the password, and then for the action itself.
async fn answer(
    management: &Management,
    request: Request,
    progress: ProgressSink,
    cancel: CancellationToken,
) -> Result<Response, CallError> {
    let Request::Authorize { action, password } = request else {
        if matches!(
            request,
            Request::ChangeAppSettings {
                changes: _,
                check_only: _
            } | Request::SetAppSecret { name: _, value: _ }
        ) {
            management
                .handle(request, Arc::clone(&progress), cancel.clone())
                .await?;
            return management
                .handle(Request::AppSettings, progress, cancel)
                .await;
        }
        return management.handle(request, progress, cancel).await;
    };
    let ask = |request| management.handle(request, Arc::clone(&progress), cancel.clone());
    let authorize = Request::Authorize {
        action: action.clone(),
        password,
    };
    let approval = match ask(authorize).await? {
        Response::Authorized { approval } => approval,
        other => return Ok(other),
    };
    ask(match action {
        Protected::RemoveApp(id) => Request::RemoveApp { id, approval },
        Protected::DeleteAppData(id) => Request::DeleteAppData {
            typed: id.to_string(),
            id,
            approval,
        },
    })
    .await
}

/// Carry out a request of this page and show the answer.
pub fn run(
    console: &ConsoleHandle,
    management: Option<&Management>,
    limits: &PackagesConfig,
    job: Job,
) {
    let Some(management) = management.cloned() else {
        console.update(|state| {
            state.app.busy = None;
            state.app.message = Some("Applications are not available with --serve.".to_owned());
        });
        return;
    };
    let (console, limits) = (console.clone(), limits.clone());
    tokio::spawn(async move {
        let cancel = console.update(|state| state.app.cancel.clone());
        let shown = console.clone();
        let progress: ProgressSink = Arc::new(move |phase, fraction| {
            let percent =
                fraction.map_or_else(String::new, |part| format!(" {:.0}%", part * 100.0));
            let line = format!("{}{percent}", text::printable(&phase));
            shown.update(|state| {
                if state.app.busy.is_some() {
                    state.app.busy = Some(line);
                }
            });
        });
        let cancel = cancel.unwrap_or_default();
        let answer = match job {
            Job::Ask(request) => answer(&management, request, progress, cancel)
                .await
                .map(|response| Answer::Service(Box::new(response))),
            Job::Build(folder, out) => {
                work(limits, progress, cancel, move |limits, progress, cancel| {
                    packages::build(&folder, &out, limits, progress, cancel)
                })
                .await
                .map(|built| Answer::Report(app_text::built(&built)))
            }
            Job::Check(path) => check(path, limits, progress, cancel)
                .await
                .map(Answer::Report),
        };
        console.update(|state| state.app.finish(answer));
        load(&console, &management).await;
    });
}

pub async fn load(console: &ConsoleHandle, management: &Management) {
    let quiet = Arc::new(|_, _| {});
    let answer = management.handle(Request::App, quiet, CancellationToken::new());
    if let Ok(Response::App(view)) = answer.await {
        console.update(|state| state.app.view = Some(view));
    }
    let quiet = Arc::new(|_, _| {});
    let answer = management.handle(Request::KeptAppData, quiet, CancellationToken::new());
    if let Ok(Response::KeptAppData(kept)) = answer.await {
        console.update(|state| state.app.kept = kept);
    }
}

pub fn render(page: &mut AppPage, size: (u16, u16)) -> String {
    let mut body = String::with_capacity(1_024);
    ui::push_header(&mut body, "RustHost Menu / Application");
    body.push('\n');
    let controls = match (&page.question, &page.view) {
        (Question::Approve(review), _) => review.render(&mut body),
        (Question::Settings(items), _) => settings::render(&mut body, items, page.setting.index()),
        (Question::Reset(prompt, _), _) => {
            body.push_str(&text::printable(prompt));
            "[Y] Yes  [N] No".to_owned()
        }
        (Question::Cancel, _) => {
            body.push_str(app_text::CANCEL_QUESTION);
            "[Y] Yes  [N] No".to_owned()
        }
        (Question::Publish, _) => {
            body.push_str(app_text::PUBLISH_QUESTION);
            "[Y] Yes, make them public  [N] No".to_owned()
        }
        (Question::Report(report), _) => {
            body.push_str(&text::printable(report));
            "[Enter] Close  [↑↓/jk] Scroll".to_owned()
        }
        (Question::None, Some(view)) => {
            body.push_str(&text::printable(&app_text::view(view)));
            if !page.kept.is_empty() {
                body.push_str("\nData of removed applications:\n");
                body.push_str(&text::printable(&app_text::kept(&page.kept)));
            }
            page.controls(view)
        }
        (Question::None, None) => {
            body.push_str("The state of the application is not known yet.\n");
            "[Esc] Back".to_owned()
        }
    };
    let mut footer = String::new();
    if let Some(entry) = &page.entry {
        let shown = if matches!(entry.purpose, Purpose::Password(_) | Purpose::Secret(_)) {
            "•".repeat(entry.text.chars().count())
        } else {
            text::printable(&entry.text)
        };
        if let Some(message) = &page.message {
            let _ = writeln!(footer, "{}", ui::yellow(message.trim_end()));
        }
        let _ = writeln!(footer, "{}: {shown}▏", text::printable(&entry.prompt));
        let controls = if matches!(entry.purpose, Purpose::Setting(_) | Purpose::Secret(_)) {
            "[Enter] Save  [Esc] Cancel"
        } else {
            "[Enter] Continue  [Esc] Cancel"
        };
        ui::push_controls_footer(&mut footer, controls);
        return page.viewport.compose(&body, &footer, size);
    }
    if let Some(busy) = &page.busy {
        let end = match &page.cancel {
            Some(token) if token.is_cancelled() => "  Cancelling…",
            Some(_) => "  [N] Cancel",
            None => "",
        };
        let _ = writeln!(footer, "{}{end}", ui::dim(&format!("{busy}…")));
    } else if let Some(message) = &page.message {
        let _ = writeln!(footer, "{}", ui::yellow(message.trim_end()));
    }
    ui::push_controls_footer(&mut footer, &controls);
    page.viewport.compose(&body, &footer, size)
}
