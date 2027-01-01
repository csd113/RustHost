//! Carries out a management command and talks to the operator.

use std::{
    io::{self, IsTerminal as _, Write as _},
    path::Path,
    process::ExitCode,
    sync::{Arc, Mutex, PoisonError},
};

use rusthost::{
    lifecycle::{CliArgs, resolve_config_paths},
    management::{
        AppPackageRequest, AppPlan, CONFLICT, CallError, ChangeKind, CommitRequest, Consent, Plan,
        ProgressSink, Protected, Request, Response, SiteState, Wanted, app_text,
        client::{self, Client},
        packages::{self, Inspected, PackagesConfig},
        text,
    },
};
use rusthost_package::{id::PackageId, signature::PublisherKey};
use serde::Serialize;
use tokio_util::sync::CancellationToken;

use super::{
    commands::{CONSENTS, Command, Install, Optional, Parsed},
    secret,
};

type Outcome<T = ()> = Result<T, String>;

fn say(text: &str) {
    // A closed pipe leaves nothing useful to do.
    let _ = write!(io::stdout(), "{text}");
}

fn note(text: &str) {
    let _ = writeln!(io::stderr(), "{text}");
}

fn describe(error: &CallError) -> String {
    format!("{} [{}]", text::printable(&error.message), error.code)
}

/// Run a command to its end.
pub async fn run(args: CliArgs, parsed: Parsed) -> ExitCode {
    let outcome = match &parsed.command {
        Command::Inspect(path) => match package_limits(&args) {
            Ok(limits) => inspect_file(path, &limits, parsed.json).await,
            Err(error) => Err(error),
        },
        Command::Build { folder, out } => match package_limits(&args) {
            Ok(limits) => build_app(folder, out, &limits, parsed.json).await,
            Err(error) => Err(error),
        },
        // Keep the installation and component activation futures off the CLI stack.
        _ => Box::pin(manage(&args, parsed)).await,
    };
    match outcome {
        Ok(()) => ExitCode::SUCCESS,
        Err(message) => {
            note(&format!("error: {message}"));
            ExitCode::from(1)
        }
    }
}

/// The operator's limits. Without settings the defaults count.
fn package_limits(args: &CliArgs) -> Outcome<PackagesConfig> {
    let (_, settings_path) = resolve_config_paths(args);
    client::load_config(&settings_path)
        .map(|config| config.packages)
        .map_err(|error| describe(&error))
}

/// Run blocking work that Ctrl-C cancels.
async fn work<T: Send + 'static>(
    work: impl FnOnce(&ProgressSink, &CancellationToken) -> Result<T, CallError> + Send + 'static,
) -> Outcome<T> {
    let cancel = CancellationToken::new();
    let stop = cancel.clone();
    let running = tokio::task::spawn_blocking(move || work(&progress(), &cancel));
    tokio::pin!(running);
    let finished = tokio::select! {
        finished = &mut running => finished,
        _ = tokio::signal::ctrl_c() => {
            note("Stopping…");
            stop.cancel();
            running.await
        }
    };
    finished
        .map_err(|error| error.to_string())?
        .map_err(|error| describe(&error))
}

async fn inspect_file(path: &Path, limits: &PackagesConfig, json: bool) -> Outcome {
    let (path, limits) = (path.to_owned(), limits.clone());
    let found =
        work(move |progress, cancel| packages::inspect(&path, &limits, progress, cancel)).await?;
    let package = found.map_err(|problems| {
        format!(
            "the package is not valid\n{}",
            text::printable(&problems.to_string())
        )
    })?;
    say(&if json {
        as_json(&package)?
    } else {
        match &package {
            Inspected::App(package) => app_text::package(package),
            Inspected::Plugin(package) => text::package(package),
        }
    });
    Ok(())
}

async fn build_app(folder: &Path, out: &Path, limits: &PackagesConfig, json: bool) -> Outcome {
    let (folder, out, limits) = (folder.to_owned(), out.to_owned(), limits.clone());
    let built =
        work(move |progress, cancel| packages::build(&folder, &out, &limits, progress, cancel))
            .await?;
    say(&if json {
        as_json(&built)?
    } else {
        app_text::built(&built)
    });
    Ok(())
}

fn as_json(value: &impl Serialize) -> Outcome<String> {
    serde_json::to_string_pretty(value)
        .map(|text| format!("{text}\n"))
        .map_err(|error| error.to_string())
}

async fn manage(args: &CliArgs, parsed: Parsed) -> Outcome {
    let (data_dir, settings_path) = resolve_config_paths(args);
    let client = Client::connect(&data_dir, &settings_path)
        .await
        .map_err(|error| describe(&error))?;
    let session = Session {
        client,
        yes: parsed.yes,
        json: parsed.json,
    };
    let outcome = session.run(parsed.command).await;
    session.client.close().await;
    outcome
}

struct Session {
    client: Client,
    yes: bool,
    json: bool,
}

/// Prints a line for each new stage and every further tenth of its progress.
fn progress() -> ProgressSink {
    let last = Mutex::new((String::new(), 0_u8));
    Arc::new(move |stage: String, fraction: Option<f64>| {
        let stage = text::printable(&stage);
        let tenths = fraction.map_or(0, |fraction| {
            (1..=10_u8)
                .filter(|tenth| fraction * 10.0 >= f64::from(*tenth))
                .max()
                .unwrap_or(0)
        });
        let mut last = last.lock().unwrap_or_else(PoisonError::into_inner);
        if last.0 != stage || last.1 < tenths {
            let line = fraction.map_or_else(
                || stage.clone(),
                |_| format!("{stage}: {}%", tenths.saturating_mul(10)),
            );
            *last = (stage, tenths);
            drop(last);
            note(&line);
        }
    })
}

impl Optional {
    fn exclusions(self, plan: &AppPlan) -> Outcome<Vec<String>> {
        let Self { mut without, with } = self;
        // Plain in-place approval makes a fresh decision. An explicit
        // --with, like an update, leaves the other declines in place.
        if plan.package.is_none() && with.is_empty() {
            return Ok(without);
        }
        for name in &with {
            let selects = |kind: &str, part: &str| match name.split_once(':') {
                Some((category, value)) => category == kind && value == part,
                None => name == part,
            };
            let capability = plan
                .capabilities
                .iter()
                .any(|item| !item.required && selects("capability", item.capability.label()));
            let plugin = plan
                .plugins
                .iter()
                .any(|item| !item.required && selects("plugin", item.id.as_str()));
            if capability && plugin {
                return Err(format!(
                    "Choose --with capability:{name} or --with plugin:{name} separately"
                ));
            }
            if !capability && !plugin {
                return Err(format!(
                    "{name} is not an optional part of this application"
                ));
            }
        }
        for name in plan.declined() {
            let matches = |part: &String| {
                part == &name || name.split_once(':').is_some_and(|(_, short)| part == short)
            };
            if !with.iter().chain(&without).any(matches) {
                without.push(name);
            }
        }
        Ok(without)
    }
}

impl Session {
    async fn ask(&self, request: Request) -> Result<Response, CallError> {
        let cancel = CancellationToken::new();
        let stop = cancel.clone();
        let answer = self.client.request(request, progress(), cancel);
        tokio::pin!(answer);
        tokio::select! {
            answer = &mut answer => answer,
            _ = tokio::signal::ctrl_c() => {
                note("Interrupt received. Waiting for the result…");
                stop.cancel();
                answer.await
            }
        }
    }

    async fn ask_or_explain(&self, request: Request) -> Outcome<Response> {
        self.ask(request).await.map_err(|error| describe(&error))
    }

    async fn run(&self, command: Command) -> Outcome {
        match command {
            // Done before, without a session.
            Command::Inspect(_) | Command::Build { folder: _, out: _ } => Ok(()),
            Command::Ask(request) => {
                let checked = matches!(request, Request::CheckUpdates { source: _ });
                let response = self.ask_or_explain(request).await?;
                self.show(&response)?;
                failures(&response)?;
                if checked && !self.json {
                    self.list_updates().await?;
                }
                Ok(())
            }
            Command::Confirm(request, question) => {
                self.confirm(&question)?;
                let response = self.ask_or_explain(request).await?;
                self.show(&response)
            }
            Command::Install(choices) => self.install(choices).await,
            Command::Update(ids, choices) => self.update(ids, choices).await,
            Command::Disable(id) => {
                self.with_dependents(&id, "Disable", |confirmed| Request::Disable {
                    id: id.clone(),
                    confirmed,
                })
                .await
            }
            Command::Remove(id) => {
                self.with_dependents(&id, "Remove", |confirmed| Request::Remove {
                    id: id.clone(),
                    confirmed,
                })
                .await?;
                if !self.json {
                    say(&format!(
                        "Settings, secrets and state are kept. To delete them too: \
                         rusthost-engine plugin delete-data {id}\n"
                    ));
                }
                Ok(())
            }
            Command::ChangeKey(name, key) => self.change_key(name, key).await,
            Command::ApproveApp(optional) => {
                let plan = self.app_plan(Request::PreviewApp).await?;
                self.approve_app(plan, optional, false).await
            }
            Command::InstallApp(request, optional) => self.install_app(request, optional).await,
            Command::RemoveApp(id) => self.remove_app(id).await,
            Command::DeleteAppData(id) => self.delete_app_data(id).await,
            Command::CancelApp { publish_files } => self.cancel_app(publish_files).await,
            Command::SetAppSecret(name) => {
                let value = Some(secret::read(&name).map_err(|error| error.to_string())?);
                let response = self
                    .ask_or_explain(Request::SetAppSecret { name, value })
                    .await?;
                self.show(&response)
            }
            Command::SetLogin(username) => {
                let password =
                    secret::read("the new password").map_err(|error| error.to_string())?;
                if io::stdin().is_terminal()
                    && secret::read("the new password again").map_err(|error| error.to_string())?
                        != password
                {
                    return Err("the two passwords differ; nothing was changed".to_owned());
                }
                let response = self
                    .ask_or_explain(Request::SetLogin { username, password })
                    .await?;
                self.show(&response)
            }
            Command::SetSecret(id, name) => {
                let value = Some(secret::read(&name).map_err(|error| error.to_string())?);
                let response = self
                    .ask_or_explain(Request::SetSecret { id, name, value })
                    .await?;
                self.show(&response)
            }
        }
    }

    fn show(&self, response: &Response) -> Outcome {
        let text = if self.json {
            as_json(response)?
        } else {
            text::response(response)
        };
        say(&text);
        Ok(())
    }

    /// # Errors
    /// Fails unless the operator says yes, or said so in advance.
    fn confirm(&self, question: &str) -> Outcome {
        if self.yes {
            return Ok(());
        }
        if !io::stdin().is_terminal() {
            return Err(format!("{question}\nAdd --yes to confirm."));
        }
        let _ = write!(io::stderr(), "{question} [y/N] ");
        let mut answer = String::new();
        io::stdin()
            .read_line(&mut answer)
            .map_err(|error| error.to_string())?;
        if matches!(answer.trim(), "y" | "Y" | "yes" | "Yes") {
            Ok(())
        } else {
            Err("nothing was changed".to_owned())
        }
    }

    /// Ask again with a confirmation if other plugins depend on this one.
    async fn with_dependents(
        &self,
        id: &PackageId,
        action: &str,
        request: impl Fn(bool) -> Request,
    ) -> Outcome {
        let dependents = match self.ask_or_explain(Request::Dependents(id.clone())).await? {
            Response::Dependents(dependents) => dependents,
            _ => Vec::new(),
        };
        let affected = dependents.iter().any(|dependent| dependent.enabled);
        if affected {
            note(&text::dependents(&dependents));
            self.confirm(&format!("{action} {id} anyway?"))?;
        }
        let response = self.ask_or_explain(request(affected)).await?;
        self.show(&response)
    }

    async fn change_key(&self, name: String, key: PublisherKey) -> Outcome {
        let Response::Sources(sources) = self.ask_or_explain(Request::Sources).await? else {
            return Err("RustHost gave an unexpected answer".to_owned());
        };
        let source = sources.iter().find(|source| source.name == name);
        let source = source.ok_or_else(|| format!("there is no source named '{name}'"))?;
        let Some(old) = source.key.clone() else {
            return Err(
                "The official source uses immutable GitHub releases and has no signing key"
                    .to_owned(),
            );
        };
        self.confirm(&text::key_change(source, &old, &key))?;
        let request = Request::ChangeSourceKey { name, old, key };
        let response = self.ask_or_explain(request).await?;
        self.show(&response)
    }

    async fn app_plan(&self, request: Request) -> Outcome<AppPlan> {
        match self.ask_or_explain(request).await? {
            Response::AppPlan(plan) => Ok(*plan),
            _ => Err("RustHost gave an unexpected answer".to_owned()),
        }
    }

    async fn install_app(&self, request: AppPackageRequest, optional: Optional) -> Outcome {
        let downgrade = request.kind == ChangeKind::Downgrade;
        let plan = self.app_plan(Request::PrepareApp(request)).await?;
        let id = plan.plan.clone();
        let stays = self.can_wait(&plan);
        let outcome = self.approve_app(plan, optional, downgrade).await;
        if outcome.is_err() && !stays {
            // The unpacked files are also deleted later without this.
            drop(self.ask(Request::DiscardApp { plan: id }).await);
        }
        outcome
    }

    /// Whether the settings that a package lacks can be added. Without an instance,
    /// nothing outlives this command.
    fn can_wait(&self, plan: &AppPlan) -> bool {
        self.client.is_remote() && plan.waits_for_settings()
    }

    async fn approve_app(&self, plan: AppPlan, optional: Optional, downgrade: bool) -> Outcome {
        note(&text::printable(&app_text::plan(&plan)));
        let waiting = if plan.package.is_some() {
            "The application is not approved, and the site is as before."
        } else {
            "The application is not approved, and visitors get 503 meanwhile. \
             See: rusthost-engine app status"
        };
        if !plan.problems.is_empty() {
            return Err(if self.can_wait(&plan) {
                app_text::WAITS_FOR_SETTINGS.to_owned()
            } else if plan.waits_for_settings() {
                format!("{waiting} Start RustHost first: only then a package can wait for them.")
            } else {
                waiting.to_owned()
            });
        }
        let without = optional.exclusions(&plan)?;
        if !without.is_empty() {
            note(&format!("Not approved: {}", without.join(", ")));
        }
        let kind = plan.package.as_ref().map(|package| package.kind);
        if self.yes && !downgrade && kind == Some(ChangeKind::Downgrade) {
            return Err("The kept data belongs to a newer version. Use app downgrade <file> --yes to accept the risk explicitly.".to_owned());
        }
        let question = match kind {
            None => "Allow this and start the application?",
            Some(ChangeKind::Install) => "Allow this and install the application?",
            Some(ChangeKind::Update) => "Allow this and update the application?",
            Some(ChangeKind::Downgrade) => {
                "Go back to the older version, at the risk described above?"
            }
        };
        self.confirm(question)
            .map_err(|reason| format!("{reason}\n{waiting}"))?;
        let request = Request::ApproveApp {
            plan: plan.plan,
            without,
        };
        let changed = self.ask_or_explain(request).await?;
        if !self.json {
            self.show(&changed)?;
        }
        let response = self.ask_or_explain(Request::App).await?;
        self.show(&response)
    }

    /// Ask for the administrator password, for one action. `--yes` does not
    /// answer this.
    async fn authorize(&self, action: Protected) -> Outcome<String> {
        let password = secret::read_from_terminal("the administrator password")
            .map_err(|error| format!("{error}\nnothing was changed"))?;
        match self
            .ask_or_explain(Request::Authorize { action, password })
            .await?
        {
            Response::Authorized { approval } => Ok(approval),
            _ => Err("RustHost gave an unexpected answer".to_owned()),
        }
    }

    async fn remove_app(&self, id: PackageId) -> Outcome {
        note(&format!(
            "This stops {id} and takes its code out of the site folder. Its database, stored \
             files, settings and secrets stay in app-data/{id}."
        ));
        let approval = self.authorize(Protected::RemoveApp(id.clone())).await?;
        let request = Request::RemoveApp {
            id: id.clone(),
            approval,
        };
        let response = self.ask_or_explain(request).await?;
        self.show(&response)?;
        if !self.json {
            say(&format!(
                "To delete its data too: rusthost-engine app delete-data {id}\n"
            ));
        }
        Ok(())
    }

    async fn delete_app_data(&self, id: PackageId) -> Outcome {
        let Response::KeptAppData(kept) = self.ask_or_explain(Request::KeptAppData).await? else {
            return Err("RustHost gave an unexpected answer".to_owned());
        };
        let data: Vec<_> = kept.into_iter().filter(|data| data.id == id).collect();
        if data.is_empty() {
            return Err(format!(
                "{id} is installed, or has no data here; remove an installed application first"
            ));
        }
        note(&text::printable(&app_text::kept(&data)));
        note("Deleting this cannot be undone, and RustHost keeps no copy.");
        if !io::stdin().is_terminal() {
            return Err("this has to be confirmed in a terminal; nothing was deleted".to_owned());
        }
        let _ = write!(io::stderr(), "Type {id} to delete all of it: ");
        let mut typed = String::new();
        io::stdin()
            .read_line(&mut typed)
            .map_err(|error| error.to_string())?;
        if typed.trim() != id.as_str() {
            return Err("nothing was deleted".to_owned());
        }
        let approval = self.authorize(Protected::DeleteAppData(id.clone())).await?;
        let request = Request::DeleteAppData {
            id,
            typed,
            approval,
        };
        let response = self.ask_or_explain(request).await?;
        self.show(&response)
    }

    async fn cancel_app(&self, mut publish_files: bool) -> Outcome {
        let Response::App(view) = self.ask_or_explain(Request::App).await? else {
            return Err("RustHost gave an unexpected answer".to_owned());
        };
        if let Some(reason) = view.app.as_ref().and_then(app_text::needs_removal) {
            return Err(reason);
        }
        if view.state == SiteState::AwaitingApproval {
            self.confirm("Discard the package that waits?")?;
            let publish_files = false;
            let response = self
                .ask_or_explain(Request::CancelApp { publish_files })
                .await?;
            return self.show(&response);
        }
        self.confirm(app_text::CANCEL_QUESTION)?;
        // Not covered by --yes: it makes private files public.
        if !publish_files && !self.yes && io::stdin().is_terminal() {
            self.confirm(app_text::PUBLISH_QUESTION)?;
            publish_files = true;
        }
        let request = Request::CancelApp { publish_files };
        let response = self.ask(request).await.map_err(|error| {
            let mut message = describe(&error);
            if !publish_files && error.code == CONFLICT {
                message.push_str("\nAdd --publish-files if they may become public.");
            }
            message
        })?;
        self.show(&response)
    }

    async fn list_updates(&self) -> Outcome {
        if let Response::Overview(overview) = self.ask_or_explain(Request::Plugins).await? {
            say(&text::updates(&overview));
        }
        Ok(())
    }

    async fn update(&self, mut ids: Vec<PackageId>, mut choices: Install) -> Outcome {
        if ids.is_empty()
            && let Response::Overview(overview) = self.ask_or_explain(Request::Plugins).await?
        {
            let outdated = overview.plugins.into_iter();
            ids = outdated
                .filter(|plugin| plugin.update.is_some())
                .map(|plugin| plugin.id)
                .collect();
        }
        if ids.is_empty() {
            say("Every plugin is up to date, as far as the downloaded catalogues show.\n");
            return Ok(());
        }
        choices.request.wanted = ids
            .into_iter()
            .map(|id| Wanted::Plugin {
                id,
                version: None,
                source: None,
            })
            .collect();
        self.install(choices).await
    }

    async fn install(&self, choices: Install) -> Outcome {
        let request = Request::Prepare(choices.request.clone());
        let Response::Plan(plan) = self.ask_or_explain(request).await? else {
            return Err("RustHost gave an unexpected answer".to_owned());
        };
        note(&text::plan(&plan));
        let commit = match self.approve(&plan, &choices) {
            Ok(commit) => commit,
            Err(reason) => {
                // The staged files are also deleted later without this.
                drop(self.ask(Request::Discard { plan: plan.id }).await);
                return Err(reason);
            }
        };
        let response = self.ask_or_explain(Request::Commit(commit)).await?;
        self.show(&response)?;
        failures(&response)
    }

    fn approve(&self, plan: &Plan, choices: &Install) -> Outcome<CommitRequest> {
        let mut commit = CommitRequest {
            plan: plan.id.clone(),
            enable: !choices.no_enable,
            without: choices
                .without
                .iter()
                .copied()
                .chain(plan.withheld())
                .collect(),
            accept: choices.accept.clone(),
        };
        // None is covered by --yes: they need an answer of their own.
        let asks = !self.yes && io::stdin().is_terminal();
        let needed = plan.consents();
        for (option, consent) in CONSENTS {
            if !needed.contains(&consent) || commit.accept.contains(&consent) {
                continue;
            }
            if !asks {
                return Err(format!(
                    "read the notes above, and add {option} if you accept them"
                ));
            }
            self.confirm(match consent {
                Consent::Unverified => "Trust a package that nobody signed?",
                Consent::ReuseData => {
                    "Trust the affected plugins with the saved settings, secrets and state?"
                }
                Consent::Downgrade => "Go back to an older version, at the risk described above?",
            })?;
            commit.accept.insert(consent);
        }
        self.confirm("Allow all of this and install?")?;
        Ok(commit)
    }
}

/// Partial failures also end with an error code.
fn failures(response: &Response) -> Outcome {
    let failed = match response {
        Response::Installed(results) => results.iter().any(|result| result.error.is_some()),
        Response::Checked(checks) => {
            !checks.is_empty() && checks.iter().all(|check| check.error.is_some())
        }
        _ => false,
    };
    if failed {
        Err("not everything succeeded; see above".to_owned())
    } else {
        Ok(())
    }
}
