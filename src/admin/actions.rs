//! What the page may ask for.
//!
//! This list is the border between the browser and the management service. An
//! action names plugins, uploads and settings, but never a file or a folder of
//! this computer, and no answer contains one.

use std::{collections::BTreeSet, path::Path, sync::Arc};

use rusthost_package::{Version, id::PackageId, signature::PublisherKey};
use serde::Deserialize;
use serde_json::{Value, json};

use super::{
    operations::{About, Lane, Operation},
    uploads::Uploads,
    watch::Topic,
};
use crate::{
    management::{
        CommitRequest, Management, Overview, PlanItem, PrepareRequest, Request, Response,
        SettingChange, SourceCheck, Wanted, show_key, tor_install_request,
    },
    plugins::failure::{NOT_FOUND, Result, code, failed, refuse},
};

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
    fn read(&self) -> Result<PublisherKey> {
        self.0
            .parse()
            .map_err(|problem: String| refuse(code::INVALID_ARGUMENTS, problem))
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
pub enum Action {
    // These change nothing.
    Plugin(PackageId),
    Available,
    Settings(PackageId),
    Sources,
    Usage(PackageId),
    Report(PackageId),
    AppSettings,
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
    // The application in the site folder.
    PreviewApp,
    ApproveApp {
        plan: String,
        without: Vec<String>,
    },
    CancelApp {
        publish_files: bool,
    },
    ReloadApp,
    ChangeAppSettings {
        changes: Vec<SettingChange>,
        check_only: bool,
    },
    SetAppSecret {
        name: String,
        value: Option<String>,
    },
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
    /// Keep the file until it has been read.
    PrepareUpload {
        upload: String,
        with: BTreeSet<PackageId>,
        trust_key: Option<PublisherKey>,
    },
}

/// What a plugin, a source or its settings can change.
const PLUGINS: &[Topic] = &[Topic::Plugins, Topic::App, Topic::Tor];

impl Action {
    /// What to call it while it runs, and which readings are out of date
    /// afterwards, whether or not it worked.
    pub fn about(&self) -> (About, &'static [Topic]) {
        let read = || (About::new("Loading", Lane::Read), &[][..]);
        let change = |title| About::new(title, Lane::Change);
        match self {
            Self::Plugin(_)
            | Self::Available
            | Self::Settings(_)
            | Self::Sources
            | Self::Usage(_)
            | Self::Report(_)
            | Self::AppSettings => read(),
            Self::PreparePlugins {
                wanted: _,
                with: _,
                refresh: false,
            }
            | Self::PrepareUpload {
                upload: _,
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
            | Self::PrepareTor => (change("Checking packages").cancellable(), PLUGINS),
            Self::Commit(_) => (change("Installing"), PLUGINS),
            Self::Discard { plan: _ } => (About::new("Discarding", Lane::Control), &[]),
            Self::Enable(id) => (change("Enabling").of(id), PLUGINS),
            Self::Disable { id, confirmed: _ } => (change("Disabling").of(id), PLUGINS),
            Self::Restart(id) => (change("Restarting").of(id), PLUGINS),
            Self::Remove { id, confirmed: _ } => (change("Removing").of(id), PLUGINS),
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
            Self::ChangeAppSettings {
                changes: _,
                check_only,
            } => (
                change("Saving settings").of(&"the application"),
                if *check_only { &[] } else { &[Topic::App] },
            ),
            Self::SetAppSecret { name: _, value: _ } => (
                change("Saving a secret").of(&"the application"),
                &[Topic::App],
            ),
            Self::AddSource {
                name: _,
                location: _,
                key: _,
            } => (change("Adding a source"), PLUGINS),
            Self::RemoveSource(name) => (change("Removing the source").of(name), PLUGINS),
            Self::ChangeSourceKey {
                name,
                old: _,
                key: _,
            } => (change("Changing the key").of(name), PLUGINS),
            Self::RevokeKey(_) => (change("Revoking a key"), PLUGINS),
            Self::CancelJob(id) => (
                About::new("Cancelling", Lane::Control).of(&format!("job {id}")),
                &[Topic::Jobs],
            ),
            Self::RetryJob(id) => (
                About::new("Running again", Lane::Job)
                    .of(&format!("job {id}"))
                    .cancellable(),
                &[Topic::Jobs],
            ),
            Self::CheckUpdates => (change("Checking for plugin updates").cancellable(), PLUGINS),
            Self::PreviewApp => (change("Checking the application"), &[Topic::App]),
            Self::ApproveApp {
                plan: _,
                without: _,
            } => (change("Activating the application"), &[Topic::App]),
            Self::CancelApp { publish_files: _ } => {
                (change("Returning to static hosting"), &[Topic::App])
            }
            Self::ReloadApp => (change("Reloading the application"), &[Topic::App]),
        }
    }

    /// Whether the answer has values that the operator edits.
    pub const fn shows_settings(&self) -> bool {
        matches!(self, Self::Settings(_) | Self::AppSettings)
    }

    fn work(self) -> Result<Work> {
        let request = match self {
            Self::Plugin(id) => Request::Plugin(id),
            Self::Available => Request::Available,
            Self::Settings(id) => Request::Settings(id),
            Self::Sources => Request::Sources,
            Self::Usage(id) => Request::Usage(id),
            Self::Report(id) => Request::Report(id),
            Self::AppSettings => Request::AppSettings,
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
                with,
                trust_key,
            } => {
                return Ok(Work::PrepareUpload {
                    upload,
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
            Self::PreviewApp => Request::PreviewApp,
            Self::ApproveApp { plan, without } => Request::ApproveApp { plan, without },
            Self::CancelApp { publish_files } => Request::CancelApp { publish_files },
            Self::ReloadApp => Request::ReloadApp,
            Self::ChangeAppSettings {
                changes,
                check_only,
            } => Request::ChangeAppSettings {
                changes,
                check_only,
            },
            Self::SetAppSecret { name, value } => Request::SetAppSecret { name, value },
        };
        Ok(Work::Ask(request))
    }

    /// Do it, and report to `operation` meanwhile.
    ///
    /// # Errors
    /// Returns what the management service refused.
    pub async fn run(
        self,
        management: &Management,
        uploads: &Uploads,
        operation: &Arc<Operation>,
    ) -> Result<Value> {
        let asking = Arc::clone(operation);
        let ask = move |request| {
            let reporting = Arc::clone(&asking);
            let progress = Arc::new(move |text, fraction| reporting.report(text, fraction));
            management.handle(request, progress, asking.cancel.clone())
        };
        let prepare = |path, with, trust_key| {
            ask(Request::Prepare(PrepareRequest {
                wanted: vec![Wanted::File(path)],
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
                upload,
                with,
                trust_key,
            } => {
                let file = uploads.open(&upload)?;
                let response = prepare(file.path(), with, trust_key).await?;
                if let Response::Plan(plan) = &response {
                    file.keep_for(&plan.id);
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
                prepare(package.path, with, trust_key).await?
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
            operation.report(format!("Asking {}", source.name), Some(fraction));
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
            json!({ "plugins": plugins, "found": found, "kept": kept })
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
        }),
        Response::AppPlan(plan) => {
            let permissions: Vec<_> = plan
                .capabilities
                .iter()
                .map(|item| item.capability.permission())
                .collect();
            json!({ "plan": plan, "permissions": permissions })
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
