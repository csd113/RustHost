//! What the page may ask for.
//!
//! This list is the border between the browser and the management service. An
//! action names plugins, uploads and settings, but never a file or a folder of
//! this computer, and no answer contains one.

mod application;
mod backup;

use std::{collections::BTreeSet, path::Path, sync::Arc};

use rusthost_package::{Version, id::PackageId, signature::PublisherKey};
use serde::Deserialize;
use serde_json::{Value, json};

use self::{application::AppAction, backup::Backup};
use super::{
    operations::{About, Lane, Operation},
    uploads::{MAX_KEPT, Uploads},
    watch::Topic,
};
use crate::{
    management::{
        CommitRequest, Management, Overview, PlanItem, PrepareRequest, ProgressSink, Request,
        Response, SettingChange, SourceCheck, Wanted, packages::PackagesConfig, show_key,
        tor_install_request,
    },
    plugins::failure::{NOT_FOUND, Result, code, failed, refuse},
};
pub(super) use backup::Review;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WantedPlugin {
    id: PackageId,
    version: Option<Version>,
    source: Option<String>,
}

impl From<WantedPlugin> for Wanted {
    fn from(
        WantedPlugin {
            id,
            version,
            source,
        }: WantedPlugin,
    ) -> Self {
        Self::Plugin {
            id,
            version,
            source,
        }
    }
}

/// A key as somebody typed it. A wrong one is refused with a reason, unlike a
/// request that cannot be read.
#[derive(Deserialize)]
#[serde(transparent)]
pub struct TypedKey(String);

impl TypedKey {
    pub fn read(&self) -> Result<PublisherKey> {
        self.0
            .parse()
            .map_err(|problem: String| refuse(code::INVALID_ARGUMENTS, problem))
    }
}

/// Everything the page may ask for.
#[derive(Deserialize)]
#[serde(untagged)]
pub enum Action {
    App(AppAction),
    Backup(Backup),
    Engine(EngineAction),
}

impl Action {
    /// What to call it while it runs, and which readings are out of date
    /// afterwards, whether or not it worked.
    pub fn about(&self) -> (About, &'static [Topic]) {
        match self {
            Self::Backup(action) => action.about(),
            Self::App(action) => action.about(),
            Self::Engine(action) => action.about(),
        }
    }

    /// Whether the answer has values that the operator edits.
    pub const fn shows_settings(&self) -> bool {
        matches!(
            self,
            Self::App(AppAction::AppSettings) | Self::Engine(EngineAction::Settings(_))
        )
    }

    /// The approval that it needs, which was given to one session.
    pub const fn approval(&self) -> Option<&String> {
        match self {
            Self::Backup(action) => action.approval(),
            Self::App(action) => action.approval(),
            Self::Engine(_) => None,
        }
    }

    /// Do it, and report to the operation meanwhile.
    ///
    /// # Errors
    /// Returns what the management service refused.
    pub async fn run(self, context: Context<'_>) -> Result<Value> {
        match self {
            Self::Backup(action) => action.run(context).await,
            Self::App(action) => action.run(context).await,
            Self::Engine(action) => action.run(context).await,
        }
    }
}

/// What an action works with.
#[derive(Clone, Copy)]
pub struct Context<'a> {
    pub session: &'a str,
    pub maintenance: &'a tokio::sync::mpsc::Sender<crate::management::maintenance::Maintenance>,
    pub management: &'a Management,
    pub uploads: &'a Uploads,
    pub limits: &'a PackagesConfig,
    pub operation: &'a Arc<Operation>,
}

impl Context<'_> {
    pub fn progress(self) -> ProgressSink {
        let operation = Arc::clone(self.operation);
        Arc::new(move |text, fraction| operation.report(text, fraction))
    }

    pub async fn ask(self, request: Request) -> Result<Response> {
        let cancel = self.operation.cancel.clone();
        self.management
            .handle(request, self.progress(), cancel)
            .await
    }
}

/// It has no `Debug` form because it can carry a secret.
#[derive(Deserialize)]
#[serde(
    tag = "type",
    content = "data",
    rename_all = "kebab-case",
    deny_unknown_fields
)]
pub enum EngineAction {
    // These change nothing.
    Plugin(PackageId),
    Dependents(PackageId),
    Available,
    Settings(PackageId),
    Sources,
    Usage(PackageId),
    Report(PackageId),
    // Installing, in two steps.
    PreparePlugins {
        wanted: Vec<WantedPlugin>,
        #[serde(default)]
        with: BTreeSet<PackageId>,
        #[serde(default)]
        refresh: bool,
    },
    PrepareUpload {
        upload: String,
        #[serde(default)]
        additional_uploads: Vec<String>,
        #[serde(default)]
        with: BTreeSet<PackageId>,
        trust_key: Option<TypedKey>,
    },
    /// A package in the plugins folder, by the name of its file.
    PrepareFound {
        name: String,
        #[serde(default)]
        with: BTreeSet<PackageId>,
        trust_key: Option<TypedKey>,
    },
    PrepareTor,
    Commit(CommitRequest),
    Discard {
        plan: String,
    },
    // Installed plugins.
    Enable(PackageId),
    Disable {
        id: PackageId,
        confirmed: bool,
    },
    Restart(PackageId),
    Remove {
        id: PackageId,
        confirmed: bool,
    },
    DeleteData(PackageId),
    ChangeSettings {
        id: PackageId,
        changes: Vec<SettingChange>,
        check_only: bool,
    },
    SetSecret {
        id: PackageId,
        name: String,
        value: Option<String>,
    },
    Monitor {
        id: PackageId,
        enabled: bool,
    },
    CancelJob(u64),
    RetryJob(u64),
    // Sources of plugins.
    CheckUpdates,
    AddSource {
        name: Option<String>,
        location: String,
        key: TypedKey,
    },
    RemoveSource(String),
    ChangeSourceKey {
        name: String,
        old: PublisherKey,
        key: TypedKey,
    },
    RevokeKey(PublisherKey),
}

/// What to do for an action.
enum Work {
    Ask(Request),
    /// One source after the other, to say which one is asked.
    CheckSources,
    /// Find the package first.
    PrepareFound {
        name: String,
        with: BTreeSet<PackageId>,
        trust_key: Option<PublisherKey>,
    },
    /// Keep every file until the whole local set has been reviewed.
    PrepareUpload {
        ids: Vec<String>,
        with: BTreeSet<PackageId>,
        trust_key: Option<PublisherKey>,
    },
}

/// What a plugin, a source or its settings can change.
const PLUGINS: &[Topic] = &[Topic::Plugins, Topic::App, Topic::Tor];
const CATALOGUES: &[Topic] = &[Topic::Plugins, Topic::App, Topic::Tor, Topic::Catalogue];

impl EngineAction {
    fn about(&self) -> (About, &'static [Topic]) {
        let read = || (About::new("Loading", Lane::Read), &[][..]);
        let change = |title| About::new(title, Lane::Change);
        match self {
            Self::Plugin(_)
            | Self::Dependents(_)
            | Self::Available
            | Self::Settings(_)
            | Self::Sources
            | Self::Usage(_)
            | Self::Report(_) => read(),
            Self::PreparePlugins {
                wanted: _,
                with: _,
                refresh: false,
            }
            | Self::PrepareUpload {
                upload: _,
                additional_uploads: _,
                with: _,
                trust_key: _,
            }
            | Self::PrepareFound {
                name: _,
                with: _,
                trust_key: _,
            } => (change("Checking packages").cancellable(), &[]),
            // These ask the sources first.
            Self::PreparePlugins {
                wanted: _,
                with: _,
                refresh: true,
            }
            | Self::PrepareTor => (change("Checking packages").cancellable(), CATALOGUES),
            Self::Commit(_) => (change("Installing"), CATALOGUES),
            Self::Discard { plan: _ } => (About::new("Discarding", Lane::Control), &[]),
            Self::Enable(id) => (change("Enabling").of(id), PLUGINS),
            Self::Disable { id, confirmed: _ } => (change("Disabling").of(id), PLUGINS),
            Self::Restart(id) => (change("Restarting").of(id), PLUGINS),
            Self::Remove { id, confirmed: _ } => (change("Removing").of(id), CATALOGUES),
            Self::DeleteData(id) => (change("Deleting data").of(id), PLUGINS),
            Self::ChangeSettings {
                id,
                changes: _,
                check_only,
            } => (
                change("Saving settings").of(id),
                if *check_only { &[] } else { PLUGINS },
            ),
            Self::SetSecret {
                id,
                name: _,
                value: _,
            } => (change("Saving a secret").of(id), PLUGINS),
            Self::Monitor { id, enabled: _ } => (change("Saving").of(id), &[Topic::Plugins]),
            Self::AddSource {
                name: _,
                location: _,
                key: _,
            } => (change("Adding a source"), CATALOGUES),
            Self::RemoveSource(name) => (change("Removing the source").of(name), CATALOGUES),
            Self::ChangeSourceKey {
                name,
                old: _,
                key: _,
            } => (change("Changing the key").of(name), CATALOGUES),
            Self::RevokeKey(_) => (change("Revoking a key"), CATALOGUES),
            Self::CancelJob(id) => (
                About::new("Cancelling", Lane::Control).of(&format!("job {id}")),
                &[Topic::Jobs],
            ),
            Self::RetryJob(id) => (
                About::new("Retrying", Lane::Job)
                    .of(&format!("job {id}"))
                    .cancellable(),
                &[Topic::Jobs],
            ),
            Self::CheckUpdates => (
                change("Checking for plugin updates").cancellable(),
                CATALOGUES,
            ),
        }
    }

    fn work(self) -> Result<Work> {
        let request = match self {
            Self::Plugin(id) => Request::Plugin(id),
            Self::Dependents(id) => Request::Dependents(id),
            Self::Available => Request::Available,
            Self::Settings(id) => Request::Settings(id),
            Self::Sources => Request::Sources,
            Self::Usage(id) => Request::Usage(id),
            Self::Report(id) => Request::Report(id),
            Self::PreparePlugins {
                wanted,
                with,
                refresh,
            } => Request::Prepare(PrepareRequest {
                wanted: wanted.into_iter().map(Wanted::from).collect(),
                with,
                refresh,
                trust_key: None,
            }),
            Self::PrepareUpload {
                upload,
                additional_uploads,
                with,
                trust_key,
            } => {
                if additional_uploads.len() >= MAX_KEPT {
                    return Err(refuse(
                        code::INVALID_ARGUMENTS,
                        format!("Choose up to {MAX_KEPT} files at a time"),
                    ));
                }
                return Ok(Work::PrepareUpload {
                    ids: std::iter::once(upload).chain(additional_uploads).collect(),
                    with,
                    trust_key: trust_key.as_ref().map(TypedKey::read).transpose()?,
                });
            }
            Self::PrepareFound {
                name,
                with,
                trust_key,
            } => {
                return Ok(Work::PrepareFound {
                    name,
                    with,
                    trust_key: trust_key.as_ref().map(TypedKey::read).transpose()?,
                });
            }
            Self::PrepareTor => Request::Prepare(tor_install_request()?),
            Self::Commit(request) => Request::Commit(request),
            Self::Discard { plan } => Request::Discard { plan },
            Self::Enable(id) => Request::Enable(id),
            Self::Disable { id, confirmed } => Request::Disable { id, confirmed },
            Self::Restart(id) => Request::Restart(id),
            Self::Remove { id, confirmed } => Request::Remove { id, confirmed },
            Self::DeleteData(id) => Request::DeleteData(id),
            Self::ChangeSettings {
                id,
                changes,
                check_only,
            } => Request::ChangeSettings {
                id,
                changes,
                check_only,
            },
            Self::SetSecret { id, name, value } => Request::SetSecret { id, name, value },
            Self::Monitor { id, enabled } => Request::Monitor { id, enabled },
            Self::CancelJob(id) => Request::CancelJob(id),
            Self::RetryJob(id) => Request::RetryJob(id),
            Self::CheckUpdates => return Ok(Work::CheckSources),
            Self::AddSource {
                name,
                location,
                key,
            } => Request::AddSource {
                name,
                location,
                key: key.read()?,
            },
            Self::RemoveSource(name) => Request::RemoveSource(name),
            Self::ChangeSourceKey { name, old, key } => Request::ChangeSourceKey {
                name,
                old,
                key: key.read()?,
            },
            Self::RevokeKey(key) => Request::RevokeKey(key),
        };
        Ok(Work::Ask(request))
    }

    /// # Errors
    /// Returns what the management service refused.
    async fn run(self, context: Context<'_>) -> Result<Value> {
        let (uploads, operation) = (context.uploads, context.operation);
        let ask = |request| context.ask(request);
        let prepare = |wanted, with, trust_key| {
            ask(Request::Prepare(PrepareRequest {
                wanted,
                with,
                refresh: false,
                trust_key,
            }))
        };
        let response = match self.work()? {
            Work::Ask(Request::Commit(request)) => {
                let plan = request.plan.clone();
                let response = ask(Request::Commit(request)).await?;
                if let Response::Installed(results) = &response
                    && results.iter().all(|result| result.error.is_none())
                {
                    uploads.forget_installed(&plan).await;
                }
                response
            }
            Work::Ask(Request::Discard { plan }) => {
                let response = ask(Request::Discard { plan: plan.clone() }).await?;
                uploads.forget_plan(&plan).await;
                response
            }
            Work::Ask(request) => ask(request).await?,
            Work::PrepareUpload {
                ids,
                with,
                trust_key,
            } => {
                let files = ids
                    .iter()
                    .map(|id| uploads.open(id))
                    .collect::<Result<Vec<_>>>()?;
                let wanted = files.iter().map(|file| Wanted::File(file.path())).collect();
                let response = prepare(wanted, with, trust_key).await?;
                if let Response::Plan(plan) = &response {
                    for file in files {
                        file.keep_for(&plan.id);
                    }
                }
                response
            }
            Work::PrepareFound {
                name,
                with,
                trust_key,
            } => {
                let Response::Overview(Overview {
                    plugins: _,
                    catalogue_revision: _,
                    found,
                    kept: _,
                }) = ask(Request::Plugins).await?
                else {
                    return Err(gone());
                };
                let package = found
                    .into_iter()
                    .find(|found| found_name(&found.path) == name)
                    .ok_or_else(gone)?;
                prepare(vec![Wanted::File(package.path)], with, trust_key).await?
            }
            Work::CheckSources => Response::Checked(check_sources(ask, operation).await?),
        };
        describe(response)
    }
}

fn gone() -> crate::management::CallError {
    refuse(NOT_FOUND, "this package is not in the plugins folder")
}

async fn check_sources<F>(
    ask: impl Fn(Request) -> F,
    operation: &Operation,
) -> Result<Vec<SourceCheck>>
where
    F: Future<Output = Result<Response>>,
{
    let mut checked = Vec::new();
    if let Response::Sources(sources) = ask(Request::Sources).await? {
        let total = u32::try_from(sources.len()).unwrap_or(u32::MAX);
        for (done, source) in (0_u32..).zip(sources) {
            let fraction = f64::from(done) / f64::from(total.max(1));
            operation.report(format!("Checking {}", source.name), Some(fraction));
            let source = Some(source.name);
            if let Response::Checked(checks) = ask(Request::CheckUpdates { source }).await? {
                checked.extend(checks);
            }
        }
    }
    Ok(checked)
}

/// A file in the plugins folder by its name, an unpacked package by its folder.
fn found_name(path: &Path) -> String {
    let name = |path: &Path| {
        path.file_name()
            .map_or_else(String::new, |name| name.to_string_lossy().into_owned())
    };
    if path.extension().is_some() {
        return name(path);
    }
    let folder = path.parent().map_or_default(name);
    format!("{folder}/{}", name(path))
}

/// An answer for the browser.
///
/// # Errors
/// Fails only if the answer has no JSON form.
pub fn describe(response: Response) -> Result<Value> {
    let unreadable = failed::<serde_json::Error>;
    let value = match response {
        Response::Overview(Overview {
            plugins,
            catalogue_revision,
            found,
            kept,
        }) => {
            let found: Vec<Value> = found
                .into_iter()
                .map(|found| {
                    let name = found_name(&found.path);
                    match found.package {
                        Ok((id, version)) => json!({ "name": name, "id": id, "version": version }),
                        Err(problem) => json!({ "name": name, "problem": problem }),
                    }
                })
                .collect();
            json!({ "plugins": plugins, "catalogue_revision": catalogue_revision, "found": found, "kept": kept })
        }
        Response::Plan(plan) => {
            let consents: Vec<_> = plan.items.iter().map(PlanItem::consents).collect();
            json!({ "plan": plan, "consents": consents })
        }
        Response::App(view) => json!({
            "state": view.state,
            "app": view.app,
            "problem": view.problem,
            "has_manifest": view.manifest_in_site.is_some(),
            "packages": view.packages_in_site,
            "publisher": view.app.as_ref().and_then(|app| app.publisher.as_ref()).map(show_key),
        }),
        Response::AppPlan(plan) => {
            let permissions: Vec<_> = plan
                .capabilities
                .iter()
                .map(|item| item.capability.permission())
                .collect();
            let package = plan.package.as_ref();
            let publisher = package.map_or_else(
                || {
                    plan.installed
                        .as_ref()
                        .and_then(|installed| installed.publisher.as_ref())
                },
                |package| package.publisher.as_ref(),
            );
            json!({
                "plan": plan,
                "permissions": permissions,
                "publisher": publisher.map(show_key),
            })
        }
        Response::Sources(sources) => {
            let keys: Vec<_> = sources
                .iter()
                .map(|source| source.key.as_ref().map(show_key))
                .collect();
            json!({ "sources": sources, "keys": keys })
        }
        // The result of a job may name files. The page shows only how it went.
        Response::Answer(_) => Value::Null,
        response => serde_json::to_value(response)
            .map_err(unreadable("The answer cannot be shown"))?
            .get_mut("data")
            .map_or(Value::Null, Value::take),
    };
    Ok(value)
}
