//! Web-only operator actions. No free-form plugin ID, arguments or file grants.
//! The plugin's confirmation stays with the session that reviewed the preview.

use std::time::{Duration, Instant};

use rusthost_package::{Version, id::PackageId};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use serde_json::{Value, json};

use super::Context;
use crate::admin::{
    access::Permission,
    operations::{About, Lane},
    watch::Topic,
};
use crate::{
    management::{CallRequest, Request, Response, maintenance::Outcome},
    plugins::{
        endpoint::random_name,
        failure::{CallError, Result, code, failed, refuse},
        integrations::backup,
    },
};

#[derive(Deserialize)]
#[serde(tag = "type", content = "data", deny_unknown_fields)]
pub(in crate::admin) enum Backup {
    #[serde(rename = "backup-status")]
    Status,
    #[serde(rename = "backup-list")]
    List,
    #[serde(rename = "backup-inspect")]
    Inspect { archive: Archive },
    #[serde(rename = "backup-verify")]
    Verify { archive: Archive },
    #[serde(rename = "backup-create")]
    Create {
        target: Option<PackageId>,
        #[serde(default)]
        include: Vec<Sensitive>,
    },
    #[serde(rename = "backup-preview")]
    Preview {
        archive: Archive,
        #[serde(default)]
        include: Vec<Extra>,
    },
    #[serde(rename = "backup-restore")]
    Restore { review: String, approval: String },
    #[serde(rename = "backup-recover")]
    Recover,
}

#[derive(Deserialize, Serialize)]
#[serde(try_from = "String")]
pub(in crate::admin) struct Archive(String);

impl TryFrom<String> for Archive {
    type Error = &'static str;
    fn try_from(name: String) -> std::result::Result<Self, Self::Error> {
        if name.starts_with('.')
            || std::path::Path::new(&name)
                .extension()
                .is_none_or(|ext| ext != "tar")
            || name.len() > 255
            || name.contains(['/', '\\', ':'])
            || name.contains(char::is_control)
        {
            return Err("Choose a backup filename from the archive list");
        }
        Ok(Self(name))
    }
}

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "kebab-case")]
pub(in crate::admin) enum Sensitive {
    AppSecrets,
    Tls,
    OnionIdentity,
}

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "kebab-case")]
pub(in crate::admin) enum Extra {
    Settings,
    Tls,
    OnionIdentity,
}

pub(in crate::admin) struct Review {
    id: String,
    created: Instant,
    restore: CallRequest,
}

fn request(operation: &str, args: Value) -> Result<CallRequest> {
    Ok(CallRequest {
        operation: format!("{}.{operation}", backup::ID)
            .parse()
            .map_err(failed("Unknown Backup operation"))?,
        args,
        inputs: Vec::new(),
        out: None,
    })
}

impl Backup {
    pub(super) fn about(&self) -> (About, &'static [Topic]) {
        let title = match self {
            Self::Status | Self::List | Self::Inspect { archive: _ } => {
                return (About::new("Reading backups", Lane::Read), &[]);
            }
            Self::Verify { archive: _ } => "Verifying backup",
            Self::Preview {
                archive: _,
                include: _,
            } => "Verifying restore preview",
            Self::Create {
                target: _,
                include: _,
            } => "Creating backup",
            Self::Restore {
                review: _,
                approval: _,
            } => "Restoring backup",
            Self::Recover => "Recovering restore",
        };
        let job = About::new(title, Lane::Job).of(&backup::ID);
        (
            if matches!(self, Self::Recover) {
                job
            } else {
                job.cancellable()
            },
            &Topic::ALL,
        )
    }

    pub(super) const fn approval(&self) -> Option<&String> {
        if let Self::Restore {
            approval,
            review: _,
        } = self
        {
            Some(approval)
        } else {
            None
        }
    }

    fn call(self, context: Context<'_>) -> Result<CallRequest> {
        match self {
            Self::Status => request("status", json!({})),
            Self::List => request("list", json!({})),
            Self::Recover => request("recover", json!({})),
            Self::Inspect { archive } => request("inspect", json!({ "archive": archive })),
            Self::Verify { archive } => request("verify", json!({ "archive": archive })),
            Self::Create { target, include } => request(
                "create",
                json!({
                    "target": target.as_ref().map_or("site", PackageId::as_str), "include": include
                }),
            ),
            Self::Preview { archive, include } => {
                context.management.access().review(context.session, None)?;
                request("preview", json!({ "archive": archive, "include": include }))
            }
            Self::Restore { review, approval } => {
                let access = context.management.access();
                access.consume(
                    &approval,
                    &Permission::Restore {
                        restore: review.clone(),
                    },
                )?;
                access
                    .review(context.session, None)?
                    .filter(|plan| {
                        plan.id == review && plan.created.elapsed() < Duration::from_mins(10)
                    })
                    .map(|plan| plan.restore)
                    .ok_or_else(|| {
                        refuse(
                            code::NOT_APPROVED,
                            "The restore preview is no longer valid. Preview again",
                        )
                    })
            }
        }
    }

    pub(super) async fn run(self, context: Context<'_>) -> Result<Value> {
        // Reserve the supervisor before consuming a one-use restore approval.
        let reserve = || context.management.reserve_maintenance(context.maintenance);
        let reservation = if matches!(
            self,
            Self::Restore {
                review: _,
                approval: _
            }
        ) {
            Some(reserve().await?)
        } else {
            None
        };
        let call = self.call(context)?;
        let operation = call.operation.clone();
        let preview = (operation.as_str() == "rusthost-backup.preview").then(|| call.args.clone());
        let (response, activation) = if backup::needs_stop(&call) {
            let Outcome {
                response,
                ready,
                activation,
            } = context
                .management
                .maintenance(
                    match reservation {
                        Some(slot) => slot,
                        None => reserve().await?,
                    },
                    call,
                    context.progress(),
                    context.operation.cancel.clone(),
                )
                .await?;
            (response, Some((ready, activation)))
        } else {
            (context.ask(Request::Call(call)).await?, None)
        };
        let Response::Answer(answer) = response else {
            return Err(invalid());
        };
        let result = answer.result;
        let mut shown = match operation.as_str() {
            "rusthost-backup.status" => project::<Status>(result)?,
            "rusthost-backup.create" => project::<Created>(result)?,
            "rusthost-backup.list" => project::<Archives>(result)?,
            "rusthost-backup.inspect" => project::<Manifest>(result)?,
            "rusthost-backup.verify" => project::<Verified>(result)?,
            "rusthost-backup.preview" => review(context, preview.ok_or_else(invalid)?, result)?,
            "rusthost-backup.restore" => project::<Restored>(result)?,
            "rusthost-backup.recover" => project::<Recovered>(result)?,
            _ => return Err(invalid()),
        };
        if let Some((ready, message)) = activation {
            let object = shown.as_object_mut().ok_or_else(invalid)?;
            object.insert(
                "activation".into(),
                json!({ "ready": ready, "message": message }),
            );
        }
        Ok(shown)
    }
}

fn review(context: Context<'_>, mut args: Value, result: Value) -> Result<Value> {
    let preview: Preview = serde_json::from_value(result).map_err(|_error| invalid())?;
    if preview.confirmation.is_empty() {
        return Err(invalid());
    }
    let id = random_name(24).map_err(failed("Cannot start a review"))?;
    let shown = json!({ "preview": preview, "review": id });
    args.as_object_mut()
        .ok_or_else(invalid)?
        .insert("confirm".into(), Value::String(preview.confirmation));
    context.management.access().review(
        context.session,
        Some(Review {
            id,
            created: Instant::now(),
            restore: request("restore", args)?,
        }),
    )?;
    Ok(shown)
}

fn invalid() -> CallError {
    refuse(
        code::INCOMPATIBLE,
        "Unexpected Backup response. Check plugin compatibility and hosting status",
    )
}

// Project even schema-validated results. An installed plugin supplies its own schema.
fn project<T: DeserializeOwned + Serialize>(result: Value) -> Result<Value> {
    serde_json::from_value::<T>(result)
        .and_then(serde_json::to_value)
        .map_err(|_error| invalid())
}

#[derive(Deserialize, Serialize)]
struct Status {
    running: bool,
    recovery_needed: bool,
    destination: String,
    site: Site,
    app: Option<PackageId>,
    app_data: Vec<PackageId>,
}

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "kebab-case")]
enum Site {
    Static,
    App,
    AwaitingApproval,
    Unavailable,
}

#[derive(Deserialize, Serialize)]
struct Created {
    archive: Archive,
    bytes: u64,
    files: u64,
    skipped: u64,
}

#[derive(Deserialize, Serialize)]
struct Archives {
    archives: Vec<Listed>,
    omitted: u64,
}

#[derive(Deserialize, Serialize)]
struct Listed {
    archive: Archive,
    bytes: u64,
    created: Option<String>,
    kind: Option<Kind>,
    app: Option<PackageId>,
    version: Option<Version>,
    problem: Option<String>,
}

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "kebab-case")]
enum Kind {
    Static,
    App,
    AppData,
}

#[derive(Deserialize, Serialize)]
struct Installed {
    id: PackageId,
    version: Version,
}

#[derive(Deserialize, Serialize)]
struct Application {
    id: PackageId,
    version: Version,
    publisher: Option<String>,
    plugins: Vec<PackageId>,
}

#[derive(Deserialize, Serialize)]
struct Manifest {
    format: u32,
    created: String,
    kind: Kind,
    app: Option<Application>,
    plugins: Vec<Installed>,
    sensitive: Vec<Sensitive>,
}

#[derive(Deserialize, Serialize)]
struct Verified {
    #[serde(flatten)]
    manifest: Manifest,
    files: u64,
    bytes: u64,
}

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "kebab-case")]
enum Secrets {
    FromArchive,
    KeptCurrent,
    NotAvailable,
}

#[derive(Deserialize, Serialize)]
struct Preview {
    #[serde(flatten)]
    manifest: Manifest,
    replaces: Vec<Relative>,
    app_secrets: Secrets,
    missing_plugins: Vec<PackageId>,
    running: bool,
    #[serde(skip_serializing)]
    confirmation: String,
}

#[derive(Deserialize, Serialize)]
#[serde(try_from = "String")]
struct Relative(String);

impl TryFrom<String> for Relative {
    type Error = &'static str;
    fn try_from(name: String) -> std::result::Result<Self, Self::Error> {
        if name.contains([':', '\\'])
            || name.contains(char::is_control)
            || name.split('/').any(|part| matches!(part, "" | "." | ".."))
        {
            return Err("Invalid relative name");
        }
        Ok(Self(name))
    }
}

#[derive(Deserialize, Serialize)]
struct Restored {
    files: u64,
    replaced: Option<Relative>,
    app_secrets: Secrets,
    missing_plugins: Vec<PackageId>,
}

#[derive(Deserialize, Serialize)]
struct Recovered {
    outcome: Recovery,
}

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "kebab-case")]
enum Recovery {
    NothingToDo,
    RolledBack,
    Completed,
}
