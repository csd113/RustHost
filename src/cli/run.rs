//! Carries out a management command and talks to the operator.

use std::{
    io::{self, IsTerminal as _, Write as _},
    process::ExitCode,
    sync::{Arc, Mutex, PoisonError},
};

use rusthost::{
    lifecycle::{CliArgs, resolve_config_paths},
    management::{
        CallError, CommitRequest, Consent, Plan, ProgressSink, Request, Response, Wanted, app_text,
        client::Client, inspect, text,
    },
};
use rusthost_package::{container::ContainerLimits, id::PackageId, signature::PublisherKey};
use serde::Serialize;
use tokio_util::sync::CancellationToken;

use super::{
    commands::{CONSENTS, Command, Install, Parsed},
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
        Command::Inspect(path) => inspect_file(path, parsed.json),
        _ => manage(&args, parsed).await,
    };
    match outcome {
        Ok(()) => ExitCode::SUCCESS,
        Err(message) => {
            note(&format!("error: {message}"));
            ExitCode::from(1)
        }
    }
}

fn inspect_file(path: &std::path::Path, json: bool) -> Outcome {
    match inspect(path, &ContainerLimits::PLUGIN).map_err(|error| describe(&error))? {
        Ok(package) => {
            say(&if json {
                as_json(&package)?
            } else {
                text::package(&package)
            });
            Ok(())
        }
        Err(problems) => Err(format!("the package is not valid\n{problems}")),
    }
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

impl Session {
    async fn ask(&self, request: Request) -> Result<Response, CallError> {
        let cancel = CancellationToken::new();
        let stop = cancel.clone();
        let answer = self.client.request(request, progress(), cancel);
        tokio::pin!(answer);
        tokio::select! {
            answer = &mut answer => answer,
            _ = tokio::signal::ctrl_c() => {
                note("Stopping…");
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
            Command::Inspect(path) => inspect_file(&path, self.json),
            Command::Ask(request) => {
                let checked = matches!(request, Request::CheckUpdates { source: _ });
                let response = self.ask_or_explain(request).await?;
                self.show(&response)?;
                if checked && !self.json {
                    self.list_updates().await?;
                }
                failures(&response)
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
            Command::ApproveApp { without } => self.approve_app(without).await,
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
            return Err(source.problem.clone().unwrap_or_default());
        };
        self.confirm(&text::key_change(source, &old, &key))?;
        let request = Request::ChangeSourceKey { name, old, key };
        let response = self.ask_or_explain(request).await?;
        self.show(&response)
    }

    async fn approve_app(&self, without: Vec<String>) -> Outcome {
        let Response::AppPlan(plan) = self.ask_or_explain(Request::PreviewApp).await? else {
            return Err("RustHost gave an unexpected answer".to_owned());
        };
        note(&text::printable(&app_text::plan(&plan)));
        let waiting = "The application is not approved, and visitors get 503 meanwhile. \
                       See: rusthost-engine app status";
        if !plan.problems.is_empty() {
            return Err(waiting.to_owned());
        }
        if !without.is_empty() {
            note(&format!("Not approved: {}", without.join(", ")));
        }
        self.confirm("Allow this and start the application?")
            .map_err(|reason| format!("{reason}\n{waiting}"))?;
        let request = Request::ApproveApp {
            plan: plan.plan,
            without,
        };
        self.ask_or_explain(request).await?;
        let response = self.ask_or_explain(Request::App).await?;
        self.show(&response)
    }

    async fn cancel_app(&self, mut publish_files: bool) -> Outcome {
        self.confirm(app_text::CANCEL_QUESTION)?;
        // Not covered by --yes: it makes private files public.
        if !publish_files && !self.yes && io::stdin().is_terminal() {
            self.confirm(app_text::PUBLISH_QUESTION)?;
            publish_files = true;
        }
        let request = Request::CancelApp { publish_files };
        let response = self.ask(request).await.map_err(|error| {
            let mut message = describe(&error);
            if !publish_files {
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
            without: choices.without.clone(),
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
                    "Let it use settings and state that another publisher's plugin may have left?"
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
