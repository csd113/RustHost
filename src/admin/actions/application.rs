//! What the page may ask for about the application and its packages.
//!
//! Like [`super::Action`], this names uploads and folders by a name that was
//! given out, never by their place on this computer.

use std::{borrow::Cow, path::PathBuf};

use rusthost_package::{id::PackageId, problem::Problems};
use serde::Deserialize;
use serde_json::{Value, json};

use super::{Context, TypedKey, describe};
use crate::admin::{
    operations::{About, Lane},
    watch::Topic,
};
use crate::{
    management::{
        AppPackageRequest, ChangeKind, Request, Response, SettingChange,
        packages::{self, Inspected, PackagesConfig},
    },
    plugins::{
        failure::{NOT_FOUND, PACKAGE_INVALID, Result, code, failed, refuse},
        installation::install::blocking,
    },
};

/// It has no `Debug` form because it can carry a secret.
#[derive(Deserialize)]
#[serde(
    tag = "type",
    content = "data",
    rename_all = "kebab-case",
    deny_unknown_fields
)]
pub enum AppAction {
    // These change nothing.
    AppSettings,
    /// What removed applications left behind.
    KeptAppData,
    /// Applications in the folders that the operator allowed, by name.
    BuildFolders,
    InspectFolder(String),
    InspectUpload {
        upload: String,
    },
    // Packages.
    BuildApp(String),
    CheckAppUpdates,
    DownloadAppUpdate {
        sha256: String,
    },
    PrepareApp {
        upload: String,
        kind: ChangeKind,
        trust_key: Option<TypedKey>,
    },
    DiscardApp {
        plan: String,
    },
    /// The approval was given to this session for exactly this action.
    RemoveApp {
        id: PackageId,
        approval: String,
    },
    DeleteAppData {
        id: PackageId,
        typed: String,
        approval: String,
    },
    // The application in the site folder, or the package that waits.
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

impl AppAction {
    /// See [`super::Action::about`].
    pub fn about(&self) -> (About, &'static [Topic]) {
        const APP: &[Topic] = &[Topic::App];
        let change = |title| About::new(title, Lane::Change);
        match self {
            Self::AppSettings | Self::KeptAppData | Self::BuildFolders => {
                (About::new("Loading", Lane::Read), &[])
            }
            Self::InspectFolder(name) => (change("Checking").of(name).cancellable(), &[]),
            Self::InspectUpload { upload: _ } => {
                (change("Checking the package").cancellable(), &[])
            }
            Self::CheckAppUpdates => (
                change("Checking for application updates").cancellable(),
                APP,
            ),
            Self::DownloadAppUpdate { sha256: _ } => {
                (change("Downloading the application").cancellable(), APP)
            }
            Self::BuildApp(name) => (change("Building").of(name).cancellable(), &[]),
            Self::PrepareApp {
                upload: _,
                kind: _,
                trust_key: _,
            } => (change("Checking the application").cancellable(), APP),
            Self::DiscardApp { plan: _ } => (About::new("Discarding", Lane::Control), APP),
            Self::RemoveApp { id, approval: _ } => (change("Removing").of(id), APP),
            Self::DeleteAppData {
                id,
                typed: _,
                approval: _,
            } => (change("Deleting data").of(id), APP),
            Self::PreviewApp => (change("Checking the application"), APP),
            Self::ApproveApp {
                plan: _,
                without: _,
            } => (change("Activating the application"), APP),
            Self::CancelApp { publish_files: _ } => (change("Returning to static hosting"), APP),
            Self::ReloadApp => (change("Reloading the application"), APP),
            Self::ChangeAppSettings {
                changes: _,
                check_only,
            } => (
                change("Saving settings").of(&"the application"),
                if *check_only { &[] } else { APP },
            ),
            Self::SetAppSecret { name: _, value: _ } => {
                (change("Saving a secret").of(&"the application"), APP)
            }
        }
    }

    /// The approval that it needs, which was given to one session.
    pub const fn approval(&self) -> Option<&String> {
        match self {
            Self::RemoveApp { id: _, approval }
            | Self::DeleteAppData {
                id: _,
                typed: _,
                approval,
            } => Some(approval),
            _ => None,
        }
    }

    /// # Errors
    /// Returns what the management service refused.
    pub async fn run(self, context: Context<'_>) -> Result<Value> {
        let uploads = context.uploads;
        let request = match self {
            Self::BuildFolders => return build_folders(context.limits).await,
            Self::InspectFolder(name) => {
                let limits = context.limits.clone();
                return inspect(context, move || source_folder(&limits, &name)).await;
            }
            Self::InspectUpload { upload } => {
                let file = uploads.open(&upload)?;
                let path = file.path();
                return inspect(context, move || Ok(path)).await;
            }
            Self::CheckAppUpdates => Request::CheckAppUpdates,
            Self::DownloadAppUpdate { sha256 } => Request::DownloadAppUpdate { sha256 },
            Self::BuildApp(name) => return build(context, name).await,
            Self::PrepareApp {
                upload,
                kind,
                trust_key,
            } => {
                let file = uploads.open(&upload)?;
                let request = AppPackageRequest {
                    file: file.path(),
                    kind,
                    trust_key: trust_key.as_ref().map(TypedKey::read).transpose()?,
                };
                let response = context.ask(Request::PrepareApp(request)).await;
                match &response {
                    // Initial reviews, including after a settings change,
                    // read the checked stage. Updates can need the upload
                    // again after a separate plugin installation.
                    Ok(Response::AppPlan(plan)) if kind != ChangeKind::Install => {
                        file.keep_for(&plan.plan);
                    }
                    // An unknown publisher needs a second attempt with
                    // the key that the operator supplies.
                    Err(error)
                        if !matches!(error.code.as_str(), PACKAGE_INVALID | code::CANCELLED) => {}
                    _ => file.release().await,
                }
                return describe(response?);
            }
            Self::ApproveApp { plan, without } => {
                let request = Request::ApproveApp {
                    plan: plan.clone(),
                    without,
                };
                let response = context.ask(request).await?;
                uploads.forget_installed(&plan).await;
                return describe(response);
            }
            Self::DiscardApp { plan } => {
                let request = Request::DiscardApp { plan: plan.clone() };
                let response = context.ask(request).await?;
                uploads.forget_plan(&plan).await;
                return describe(response);
            }
            Self::AppSettings => Request::AppSettings,
            Self::KeptAppData => Request::KeptAppData,
            Self::RemoveApp { id, approval } => Request::RemoveApp { id, approval },
            Self::DeleteAppData {
                id,
                typed,
                approval,
            } => Request::DeleteAppData {
                id,
                typed,
                approval,
            },
            Self::PreviewApp => Request::PreviewApp,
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
        describe(context.ask(request).await?)
    }
}

async fn build_folders(limits: &PackagesConfig) -> Result<Value> {
    let limits = limits.clone();
    blocking(move || {
        let folders = packages::source_folders(&limits);
        let names: Vec<_> = folders.into_iter().map(|folder| folder.name).collect();
        Ok(json!({ "names": names, "is_allowed": !limits.build_folders.is_empty() }))
    })
    .await
}

fn source_folder(limits: &PackagesConfig, name: &str) -> Result<PathBuf> {
    packages::source_folders(limits)
        .into_iter()
        .find(|folder| folder.name == name)
        .map(|folder| folder.path)
        .ok_or_else(|| {
            refuse(
                NOT_FOUND,
                "this folder is no longer available. Check the allowed build folders",
            )
        })
}

async fn inspect(
    context: Context<'_>,
    find: impl FnOnce() -> Result<PathBuf> + Send + 'static,
) -> Result<Value> {
    let limits = context.limits.clone();
    let (progress, cancel) = (context.progress(), context.operation.cancel.clone());
    let found = blocking(move || packages::inspect(&find()?, &limits, &progress, &cancel));
    inspected(found.await?)
}

async fn build(context: Context<'_>, name: String) -> Result<Value> {
    let limits = context.limits.clone();
    let (progress, cancel) = (context.progress(), context.operation.cancel.clone());
    let built = context.uploads.keep(move |out| {
        let folder = source_folder(&limits, &name)?;
        let built = packages::build(&folder, out, &limits, &progress, &cancel)?;
        Ok((built.file.clone(), built))
    });
    let (id, built) = built.await?;
    let name = built.file.file_name().map(|name| name.to_string_lossy());
    Ok(json!({
        "file": id,
        "name": name.map(Cow::into_owned),
        "bytes": built.bytes,
        "package": inspected(Ok(Inspected::App(built.package)))?,
    }))
}

/// What a package is, with the sentences for its permissions.
fn inspected(found: std::result::Result<Inspected, Problems>) -> Result<Value> {
    let package = found
        .map_err(|problems| refuse(PACKAGE_INVALID, format!("invalid package.\n{problems}")))?;
    let permissions: Vec<_> = match &package {
        Inspected::App(package) => package
            .capabilities
            .iter()
            .map(|item| item.capability.permission())
            .collect(),
        Inspected::Plugin(_) => Vec::new(),
    };
    let mut value = serde_json::to_value(package)
        .map_err(failed::<serde_json::Error>("The answer cannot be shown"))?;
    if let Some(value) = value.as_object_mut() {
        value.insert("permissions".to_owned(), json!(permissions));
    }
    Ok(value)
}
