//! Plugins: what is installed, found or offered, and everything about one.
//!
//! The page turns keys into requests to the management service and shows the
//! answers. It decides nothing about plugins itself.

use std::{fmt::Write as _, sync::Arc, time::Duration};

use rusthost_package::id::PackageId;
use tokio_util::sync::CancellationToken;

use crate::{
    console::{
        ConsoleHandle,
        keys::{Action, KeyEvent},
        pages::Page,
        state::{Screen, Selection},
        ui,
        viewport::Viewport,
    },
    management::{
        AvailablePlugin, CallError, CommitRequest, Consent, FoundPackage, Management, Overview,
        Plan, PluginDetails, PluginState, PluginView, PrepareRequest, ProgressSink, Request,
        Response, SettingChange, SettingView, SourceView, Usage, Wanted, text,
    },
};

const SETTLE_INTERVAL: Duration = Duration::from_secs(1);

/// What Enter does with the text being typed.
#[derive(Clone)]
enum Purpose {
    PackagePath,
    Setting(PackageId, String),
    Secret(PackageId, String),
}

struct Entry {
    purpose: Purpose,
    prompt: String,
    text: String,
}

struct Details {
    plugin: Box<PluginDetails>,
    settings: Vec<SettingView>,
    /// While monitoring is on.
    usage: Option<Usage>,
    /// A line of [`Details::lines`].
    cursor: Selection,
}

impl Details {
    /// Every line of the page, with the number of the setting it shows.
    fn lines(&self) -> Vec<(String, Option<usize>)> {
        let view = &self.plugin.plugin;
        let mut lines = vec![(
            format!("{} {}: {}", view.name, view.version, view.state.label()),
            None,
        )];
        if let Some(message) = &view.message {
            lines.push((format!("  {message}"), None));
        }
        if let Some(usage) = &self.usage {
            let usage = text::usage(usage);
            lines.extend(usage.lines().map(|line| (format!("  {line}"), None)));
        }
        lines.push((String::new(), None));
        for (number, setting) in self.settings.iter().enumerate() {
            let unit = setting.unit.as_deref().unwrap_or_default();
            let origin = if setting.changed { "" } else { " (default)" };
            let line = format!("{} = {} {unit}{origin}", setting.key, setting.value);
            lines.push((line, Some(number)));
            if let Some(problem) = &setting.problem {
                lines.push((format!("  {problem}"), None));
            }
        }
        lines.push((String::new(), None));
        let about = text::plugin(&self.plugin);
        lines.extend(about.lines().map(|line| (line.to_owned(), None)));
        lines
    }

    /// The setting under the cursor.
    fn setting(&self) -> Option<&SettingView> {
        let (_, number) = *self.lines().get(self.cursor.index())?;
        self.settings.get(number?)
    }
}

#[derive(Default)]
enum View {
    #[default]
    List,
    Details(Details),
    /// Waits for a yes to install.
    Plan(Plan),
    /// Waits for a yes to a question.
    Question(String, Request),
}

#[derive(Default)]
pub struct PluginsPage {
    overview: Overview,
    available: Vec<AvailablePlugin>,
    /// Sources whose publisher has a newer key that this version knows.
    new_keys: Vec<SourceView>,
    selected: Selection,
    view: View,
    entry: Option<Entry>,
    /// Shown while something is running. Only one action runs at a time.
    busy: Option<String>,
    /// Ends the running action, if that is possible without leaving half of it.
    cancel: Option<CancellationToken>,
    message: Option<String>,
    viewport: Viewport,
}

const BUSY: &str = "Please wait until the current action has finished.";

enum Row<'a> {
    Installed(&'a PluginView),
    Found(&'a FoundPackage),
    Available(&'a AvailablePlugin),
}

impl PluginsPage {
    pub const fn is_typing(&self) -> bool {
        self.entry.is_some()
    }

    /// Whether a question waits for an answer, wherever it is shown.
    pub const fn is_asking(&self) -> bool {
        matches!(self.view, View::Plan(_) | View::Question(_, _))
    }

    /// End a download or another action that can be ended.
    pub fn cancel(&mut self) -> bool {
        let Some(cancel) = self.cancel.take() else {
            return false;
        };
        cancel.cancel();
        self.busy = Some("Cancelling".to_owned());
        true
    }

    fn rows(&self) -> Vec<Row<'_>> {
        let offered = self.available.iter();
        let offered = offered.filter(|plugin| plugin.installed.is_none());
        self.overview
            .plugins
            .iter()
            .map(Row::Installed)
            .chain(self.overview.found.iter().map(Row::Found))
            .chain(offered.map(Row::Available))
            .collect()
    }

    fn is_changing(&self) -> bool {
        self.overview.plugins.iter().any(|plugin| {
            matches!(
                plugin.state,
                PluginState::Starting | PluginState::Stopping | PluginState::BackingOff
            )
        })
    }

    /// Begin an action, unless one is running.
    pub fn start(&mut self, what: &str, request: Request) -> Action {
        if self.busy.is_some() {
            self.message = Some(BUSY.to_owned());
            return Action::None;
        }
        let can_end = matches!(
            request,
            Request::Prepare(_) | Request::CheckUpdates { source: _ }
        );
        self.cancel = can_end.then(CancellationToken::new);
        self.busy = Some(what.to_owned());
        self.message = None;
        Action::Manage(request)
    }

    pub fn refresh(&mut self) -> Action {
        match &self.view {
            View::Details(details) => {
                let id = details.plugin.plugin.id.clone();
                self.start("Loading", Request::Plugin(id))
            }
            _ => self.start("Loading", Request::Plugins),
        }
    }

    /// `None` means the page does not use this key.
    pub fn handle_key(&mut self, key: KeyEvent) -> Option<Action> {
        if key == KeyEvent::Cancel && !self.is_asking() && self.cancel() {
            return Some(Action::None);
        }
        let action = match &self.view {
            View::List => return self.handle_list_key(key),
            View::Details(_) => return self.handle_details_key(key),
            View::Plan(plan) => match key {
                KeyEvent::Confirm => {
                    let needed = plan.consents();
                    // Only what the question below names.
                    let doubts: Vec<&str> = needed.iter().map(|need| doubt(*need)).collect();
                    let request = Request::Commit(CommitRequest {
                        plan: plan.id.clone(),
                        enable: true,
                        without: std::collections::BTreeSet::new(),
                        accept: needed.clone(),
                    });
                    if !doubts.is_empty() {
                        let question = format!("{}\n\nInstall it anyway?", doubts.join("\n"));
                        self.show(View::Question(question, request));
                        return Some(Action::None);
                    }
                    self.start("Installing", request)
                }
                KeyEvent::Cancel | KeyEvent::Back => {
                    let request = Request::Discard {
                        plan: plan.id.clone(),
                    };
                    self.start("Cancelling", request)
                }
                // It must not reload the site behind the operator's back.
                KeyEvent::Reload => return Some(Action::None),
                key => return self.scroll(key),
            },
            View::Question(_, request) => match key {
                KeyEvent::Confirm => {
                    let request = request.clone();
                    self.start("Working", request)
                }
                KeyEvent::Cancel | KeyEvent::Back => Action::None,
                _ => return Some(Action::None),
            },
        };
        self.show(View::List);
        Some(action)
    }

    /// Ask before an action. Not while another one runs: its outcome could take
    /// the place of the question just before the operator answers.
    fn ask(&mut self, question: String, request: Request) -> Action {
        if self.busy.is_some() {
            self.message = Some(BUSY.to_owned());
        } else {
            self.show(View::Question(question, request));
        }
        Action::None
    }

    fn show(&mut self, view: View) {
        self.view = view;
        self.viewport = Viewport::default();
    }

    const fn scroll(&mut self, key: KeyEvent) -> Option<Action> {
        match key {
            KeyEvent::NavigateUp => self.viewport.up(),
            KeyEvent::NavigateDown => self.viewport.down(),
            _ => return None,
        }
        Some(Action::None)
    }

    fn handle_list_key(&mut self, key: KeyEvent) -> Option<Action> {
        let count = self.rows().len();
        match key {
            KeyEvent::Reload => return Some(self.refresh()),
            KeyEvent::NavigateUp => self.selected.up(count),
            KeyEvent::NavigateDown => self.selected.down(count),
            KeyEvent::Char('c') => {
                return Some(self.start(
                    "Downloading catalogues",
                    Request::CheckUpdates { source: None },
                ));
            }
            KeyEvent::Char('a') => {
                let source = self.new_keys.first()?;
                let (old, new) = (source.key.clone()?, source.replacement.clone()?);
                let question = text::key_change(source, &old, &new);
                let request = Request::ChangeSourceKey {
                    name: source.name.clone(),
                    old,
                    key: new,
                };
                return Some(self.ask(question, request));
            }
            KeyEvent::Char('p') => {
                self.entry = Some(Entry {
                    purpose: Purpose::PackagePath,
                    prompt: "Path of a .rhp file".to_owned(),
                    text: String::new(),
                });
            }
            KeyEvent::OpenSelected | KeyEvent::Char('i') => {
                let request = match self.rows().get(self.selected.index())? {
                    Row::Installed(plugin) => Request::Plugin(plugin.id.clone()),
                    Row::Found(found) => prepare(Wanted::File(found.path.clone())),
                    Row::Available(plugin) => prepare(Wanted::Plugin {
                        id: plugin.id.clone(),
                        version: None,
                        source: Some(plugin.source.clone()),
                    }),
                };
                return Some(self.start("Loading", request));
            }
            _ => return None,
        }
        Some(Action::None)
    }

    fn handle_details_key(&mut self, key: KeyEvent) -> Option<Action> {
        let View::Details(details) = &mut self.view else {
            return None;
        };
        let count = details.lines().len();
        let view = &details.plugin.plugin;
        let id = view.id.clone();
        let setting = details.setting();
        let needed = details
            .plugin
            .dependents
            .iter()
            .any(|plugin| plugin.enabled);
        let (what, request) = match key {
            KeyEvent::NavigateUp => {
                details.cursor.up(count);
                return Some(Action::None);
            }
            KeyEvent::NavigateDown => {
                details.cursor.down(count);
                return Some(Action::None);
            }
            KeyEvent::Reload => return Some(self.refresh()),
            KeyEvent::Back => {
                self.show(View::List);
                return Some(self.refresh());
            }
            KeyEvent::OpenSelected => {
                self.entry = setting.map(|setting| edit(id, setting));
                return Some(Action::None);
            }
            KeyEvent::Char('d') => ("Saving", reset(id, setting?)),
            KeyEvent::Char('e') if view.enabled && needed => {
                let question = format!(
                    "Disable {id}?\n\n{}",
                    text::dependents(&details.plugin.dependents)
                );
                let request = Request::Disable {
                    id,
                    confirmed: true,
                };
                return Some(self.ask(question, request));
            }
            KeyEvent::Char('e') if view.enabled => (
                "Disabling",
                Request::Disable {
                    id,
                    confirmed: false,
                },
            ),
            KeyEvent::Char('e') => ("Enabling", Request::Enable(id)),
            KeyEvent::Char('s') => ("Restarting", Request::Restart(id)),
            KeyEvent::Char('u') => ("Preparing", prepare(newest(id))),
            KeyEvent::Char('w') => (
                "Saving",
                Request::Monitor {
                    enabled: !view.monitored,
                    id,
                },
            ),
            KeyEvent::Char('x') => {
                let question = format!(
                    "Remove {id}? Its settings, secrets and state are kept.\n\n{}",
                    text::dependents(&details.plugin.dependents)
                );
                let request = Request::Remove {
                    id,
                    confirmed: true,
                };
                return Some(self.ask(question, request));
            }
            _ => return None,
        };
        Some(self.start(what, request))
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
                    return self.submit(entry);
                }
            }
            _ => {}
        }
        Action::None
    }

    fn submit(&mut self, entry: Entry) -> Action {
        match entry.purpose {
            Purpose::PackagePath => match std::path::absolute(entry.text.trim()) {
                Ok(path) => self.start("Checking the package", prepare(Wanted::File(path))),
                Err(error) => {
                    self.message = Some(error.to_string());
                    Action::None
                }
            },
            Purpose::Setting(id, key) => {
                let change = SettingChange::Set {
                    key,
                    value: entry.text,
                };
                self.start("Saving", change_setting(id, change))
            }
            Purpose::Secret(id, name) => {
                let value = Some(entry.text);
                self.start("Saving", Request::SetSecret { id, name, value })
            }
        }
    }

    /// What is typed, running or to be read, above the keys of a page.
    pub fn footer(&self, controls: &str) -> String {
        let mut footer = String::new();
        if let Some(entry) = &self.entry {
            let hidden = matches!(entry.purpose, Purpose::Secret(_, _));
            let shown = if hidden {
                "•".repeat(entry.text.chars().count())
            } else {
                entry.text.clone()
            };
            let _ = writeln!(footer, "{}: {shown}▏", text::printable(&entry.prompt));
            ui::push_controls_footer(&mut footer, "[Enter] Save  [Esc] Cancel");
            return footer;
        }
        if let Some(busy) = &self.busy {
            let end = if self.cancel.is_some() {
                "  [N] Cancel"
            } else {
                ""
            };
            let _ = writeln!(footer, "{}{end}", ui::dim(&format!("{busy}…")));
        } else if let Some(message) = &self.message {
            let _ = writeln!(footer, "{}", ui::yellow(message.trim_end()));
        }
        ui::push_controls_footer(&mut footer, controls);
        footer
    }

    /// Show why an action could not even begin.
    pub fn explain(&mut self, error: &CallError) {
        self.message = Some(text::printable(&error.message));
    }

    fn finish(&mut self, outcome: Result<Response, CallError>) {
        self.busy = None;
        self.cancel = None;
        match outcome {
            Ok(Response::Plan(plan)) => self.show(View::Plan(plan)),
            Ok(Response::Installed(_) | Response::Checked(_)) => {
                self.message = outcome.ok().map(|response| text::response(&response));
            }
            Ok(Response::Saved {
                restart_needed: true,
            }) => {
                self.message = Some("Restart the plugin to use the new value.".to_owned());
            }
            Ok(_) => {}
            Err(error) => self.explain(&error),
        }
    }
}

/// Why a plan needs a second answer.
const fn doubt(consent: Consent) -> &'static str {
    match consent {
        Consent::Unverified => "Nobody signed a package in this installation.",
        Consent::ReuseData => {
            "A plugin would use settings and state that another publisher's plugin may\n\
             have left."
        }
        Consent::Downgrade => {
            "A plugin would go back to an older version. That may damage its state, such as\n\
             keys and an identity, and RustHost cannot check it."
        }
    }
}

const fn newest(id: PackageId) -> Wanted {
    Wanted::Plugin {
        id,
        version: None,
        source: None,
    }
}

fn prepare(wanted: Wanted) -> Request {
    Request::Prepare(PrepareRequest {
        wanted: vec![wanted],
        ..PrepareRequest::default()
    })
}

fn change_setting(id: PackageId, change: SettingChange) -> Request {
    Request::ChangeSettings {
        id,
        changes: vec![change],
        check_only: false,
    }
}

fn reset(id: PackageId, setting: &SettingView) -> Request {
    let key = setting.key.clone();
    if setting.secret {
        Request::SetSecret {
            id,
            name: key,
            value: None,
        }
    } else {
        change_setting(id, SettingChange::Reset { key })
    }
}

fn edit(id: PackageId, setting: &SettingView) -> Entry {
    let key = setting.key.clone();
    let prompt = if setting.accepts.is_empty() {
        key.clone()
    } else {
        format!("{key} ({})", setting.accepts)
    };
    if setting.secret {
        Entry {
            purpose: Purpose::Secret(id, key),
            prompt,
            text: String::new(),
        }
    } else {
        Entry {
            purpose: Purpose::Setting(id, key),
            prompt,
            text: setting.value.clone(),
        }
    }
}

/// Carry out a request of the page in the background, then load what it shows.
pub fn run(console: &ConsoleHandle, management: Option<&Management>, request: Request) {
    let Some(management) = management.cloned() else {
        console.update(|state| {
            state.plugins.busy = None;
            state.plugins.cancel = None;
            state.plugins.message = Some("Plugins are not available with --serve.".to_owned());
        });
        return;
    };
    let console = console.clone();
    let cancel = console
        .update(|state| state.plugins.cancel.clone())
        .unwrap_or_default();
    let progress: ProgressSink = {
        let console = console.clone();
        Arc::new(move |stage, fraction| {
            let percent =
                fraction.map_or_else(String::new, |fraction| format!(" {:.0}%", fraction * 100.0));
            console.update(|state| {
                state.plugins.busy = Some(format!("{}{percent}", text::printable(&stage)));
            });
        })
    };
    tokio::spawn(async move {
        let mut outcome = management
            .handle(request.clone(), Arc::clone(&progress), cancel.clone())
            .await;
        // From here on it is too late to cancel. Until now it was not.
        console.update(|state| state.plugins.cancel = None);
        if let Ok(Response::Plan(plan)) = &outcome
            && cancel.is_cancelled()
        {
            let discard = Request::Discard {
                plan: plan.id.clone(),
            };
            outcome = management.handle(discard, progress, cancel).await;
        }
        let opened = match request {
            Request::Plugin(id) => Some(id),
            _ => None,
        };
        load(&console, &management, opened).await;
        console.update(|state| state.plugins.finish(outcome));
        // Follow a plugin that is starting or stopping, as long as anyone looks.
        while console.update(|state| {
            state.screen == Screen::Page(Page::Plugins)
                && state.plugins.busy.is_none()
                && state.plugins.is_changing()
        }) {
            tokio::time::sleep(SETTLE_INTERVAL).await;
            load(&console, &management, None).await;
        }
    });
}

/// Ask for something that needs no progress and fails only with the page empty.
async fn ask(management: &Management, request: Request) -> Option<Response> {
    let quiet: ProgressSink = Arc::new(|_, _| {});
    let answer = management.handle(request, quiet, CancellationToken::new());
    answer.await.ok()
}

/// Read again what the page shows. `opened` is a plugin to open.
async fn load(console: &ConsoleHandle, management: &Management, opened: Option<PackageId>) {
    let shown = opened.or_else(|| {
        console.update(|state| match &state.plugins.view {
            View::Details(details) => Some(details.plugin.plugin.id.clone()),
            _ => None,
        })
    });
    let details = match shown {
        Some(id) => load_details(management, id).await,
        None => None,
    };
    super::tor::load(console, management).await;
    let overview = ask(management, Request::Plugins).await;
    let available = ask(management, Request::Available).await;
    let sources = ask(management, Request::Sources).await;
    console.update(|state| {
        let page = &mut state.plugins;
        if let Some(Response::Overview(overview)) = overview {
            page.overview = overview;
        }
        if let Some(Response::Available(available)) = available {
            page.available = available;
        }
        if let Some(Response::Sources(mut sources)) = sources {
            sources.retain(|source| source.replacement.is_some());
            page.new_keys = sources;
        }
        let count = page.rows().len();
        page.selected.clamp(count);
        // The operator may have gone on to a question in the meantime.
        if let Some(mut details) = details
            && matches!(page.view, View::List | View::Details(_))
        {
            if let View::Details(old) = &page.view {
                details.cursor = old.cursor;
            }
            details.cursor.clamp(details.lines().len());
            page.view = View::Details(details);
        }
    });
}

async fn load_details(management: &Management, id: PackageId) -> Option<Details> {
    let Response::Plugin(plugin) = ask(management, Request::Plugin(id.clone())).await? else {
        return None;
    };
    let Response::Settings(settings) = ask(management, Request::Settings(id.clone())).await? else {
        return None;
    };
    let usage = match ask(management, Request::Usage(id)).await {
        Some(Response::Usage(usage)) if usage.enabled => Some(usage),
        _ => None,
    };
    Some(Details {
        plugin,
        settings,
        usage,
        cursor: Selection::default(),
    })
}

/// The page for a window of `size` columns and rows.
pub fn render(page: &mut PluginsPage, size: (u16, u16)) -> String {
    let title = match &page.view {
        View::List => "RustHost Menu / Plugins",
        View::Details(_) => "RustHost Menu / Plugins / Details",
        View::Plan(_) => "RustHost Menu / Plugins / Install",
        View::Question(_, _) => "RustHost Menu / Plugins / Confirm",
    };
    let mut body = String::with_capacity(2_048);
    ui::push_header(&mut body, title);
    body.push('\n');
    // The row that must stay visible.
    let mut row = None;
    let controls = match &page.view {
        View::List => {
            render_list(&mut body, page, &mut row);
            "[↑/↓] Select  [Enter] Open or review  [P] Offline file\n\
             [C] Check for updates  [R] Refresh  [Esc] Back"
        }
        View::Details(details) => {
            for (number, (line, _)) in details.lines().into_iter().enumerate() {
                let is_selected = number == details.cursor.index();
                push_row(&mut body, &line, is_selected, &mut row);
            }
            "[Enter] Change setting  [D] Default  [E] Enable/disable  [S] Restart\n\
             [U] Download update  [W] Watch usage  [X] Remove  [R] Refresh  [Esc] Back"
        }
        View::Plan(plan) => {
            body.push_str(&text::plan(plan));
            "[Y] Allow and install  [N] Cancel  [↑/↓] Scroll"
        }
        View::Question(question, _) => {
            body.push_str(&text::printable(question));
            body.push('\n');
            "[Y] Yes  [N] No"
        }
    };

    let footer = page.footer(controls);
    if let Some(row) = row {
        let space = usize::from(size.1).saturating_sub(footer.lines().count());
        page.viewport.reveal(row, space);
    }
    page.viewport.compose(&body, &footer, size)
}

/// Add a line that can be selected, and remember where the selected one is.
fn push_row(body: &mut String, line: &str, is_selected: bool, row: &mut Option<usize>) {
    if is_selected {
        *row = Some(body.lines().count());
    }
    let marker = if is_selected { "> " } else { "  " };
    let _ = writeln!(body, "{marker}{}", text::printable(line));
}

fn render_list(body: &mut String, page: &PluginsPage, selected: &mut Option<usize>) {
    for source in &page.new_keys {
        let notice = format!(
            "The publisher of '{}' has a new signing key. Press A to compare it and decide.",
            text::printable(&source.name)
        );
        let _ = writeln!(body, "{}\n", ui::yellow(&notice));
    }
    let rows = page.rows();
    if rows.is_empty() {
        body.push_str(
            "No plugins are installed, and none are needed for a website.\n\n\
             Press P to review a file offline, or C to download catalogues.\n",
        );
    }
    let mut heading = "";
    for (number, row) in rows.iter().enumerate() {
        let (section, line, detail) = match row {
            Row::Installed(plugin) => (
                "Installed",
                format!(
                    "{:<28} {:<10} {}",
                    plugin.id.as_str(),
                    plugin.version.to_string(),
                    plugin.state.label()
                ),
                plugin
                    .update
                    .as_ref()
                    .map(|version| format!("version {version} is available"))
                    .or_else(|| plugin.message.clone())
                    .unwrap_or_default(),
            ),
            Row::Found(found) => {
                let name = found.path.file_name().unwrap_or_default();
                let detail = match &found.package {
                    Ok((id, version)) => format!("{id} {version}"),
                    Err(problem) => problem.clone(),
                };
                (
                    "Found in the plugins folder (offline)",
                    name.display().to_string(),
                    detail,
                )
            }
            Row::Available(plugin) => (
                "Available to download for review",
                format!(
                    "{:<28} from {} ({})",
                    plugin.id.as_str(),
                    plugin.source,
                    plugin.trust
                ),
                plugin.summary.clone(),
            ),
        };
        if section != heading {
            if !heading.is_empty() {
                body.push('\n');
            }
            let _ = writeln!(body, "{}", ui::bold(section));
            heading = section;
        }
        push_row(body, &line, number == page.selected.index(), selected);
        if !detail.is_empty() {
            let _ = writeln!(body, "      {}", ui::dim(&text::printable(&detail)));
        }
    }
}

#[cfg(test)]
#[path = "../../../tests/unit/console/plugins.rs"]
mod tests;
