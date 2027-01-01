//! Building and checking application packages. This needs no instance, and
//! nothing of a package runs.

use std::path::{Path, PathBuf};

use rusthost_package::{
    Error as PackageError, Version,
    app::{AppFolder, build_app_checked},
    id::PackageId,
    manifest::{
        PLUGIN_MANIFEST,
        app::{APP_MANIFEST, AppCapability, AppManifest},
    },
    package::Package,
    problem::Problems,
};
use serde::{Deserialize, Serialize};
use tokio_util::sync::CancellationToken;

pub use crate::host::config::PackagesConfig;
use crate::{
    app::{
        lifecycle::install::{package_error, watch},
        runtime::Program,
    },
    platform::storage::files,
    plugins::{
        failure::{Result, failed},
        installation::install::Phase,
        manage,
        views::{PackageView, plain_text, signature_text},
    },
};

/// What a package is, as far as the file itself can tell.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "kebab-case")]
pub enum Inspected {
    App(Box<AppPackageView>),
    Plugin(Box<PackageView>),
}

/// An application that was checked and not installed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppPackageView {
    pub id: PackageId,
    pub name: String,
    pub version: Version,
    pub description: Option<String>,
    pub license: Option<String>,
    /// `None` for a folder.
    pub digest: Option<String>,
    /// Of all files together.
    pub size: u64,
    pub files: usize,
    pub signature: String,
    pub has_handler: bool,
    pub schema: u32,
    /// Name, permission, reason, and whether the application needs it.
    pub capabilities: Vec<InspectedCapability>,
    pub plugins: Vec<String>,
    pub routes: Vec<String>,
    pub tasks: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InspectedCapability {
    pub capability: AppCapability,
    pub required: bool,
    pub reason: String,
}

/// A package that was built.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BuiltPackage {
    pub file: PathBuf,
    /// Size of the file.
    pub bytes: u64,
    pub package: Box<AppPackageView>,
}

fn describe(manifest: &AppManifest) -> AppPackageView {
    let optional = |required: bool| if required { "" } else { ", optional" };
    AppPackageView {
        id: manifest.id.clone(),
        name: plain_text(&manifest.name),
        version: manifest.version.clone(),
        description: manifest.description.as_deref().map(plain_text),
        license: manifest.license.as_deref().map(plain_text),
        digest: None,
        size: 0,
        files: 0,
        signature: "none".to_owned(),
        has_handler: manifest.module.is_some(),
        schema: manifest.schema.unwrap_or(0),
        capabilities: manifest
            .capabilities
            .iter()
            .map(|request| InspectedCapability {
                capability: request.capability,
                required: request.required,
                reason: plain_text(&request.reason),
            })
            .collect(),
        plugins: manifest
            .plugins
            .iter()
            .map(|need| {
                let operations = need
                    .operations
                    .iter()
                    .map(ToString::to_string)
                    .collect::<Vec<_>>();
                let publisher = need.publisher.as_ref().map_or_else(String::new, |key| {
                    format!(", publisher {}", super::show_key(key))
                });
                format!(
                    "{} {}{}{publisher} [{}]: {}",
                    need.id,
                    need.version,
                    optional(need.required),
                    operations.join(", "),
                    plain_text(&need.reason)
                )
            })
            .collect(),
        routes: manifest
            .routes
            .iter()
            .map(|route| {
                let warning = if route.cross_origin {
                    " (cross-origin requests allowed)"
                } else {
                    ""
                };
                format!(
                    "{} {} [{}]{warning}",
                    route.methods.join(", "),
                    route.path,
                    route.name
                )
            })
            .collect(),
        tasks: manifest
            .tasks
            .iter()
            .map(|task| {
                task.every.map_or_else(
                    || format!("{} on request", task.name),
                    |ms| format!("{} every {ms} ms", task.name),
                )
            })
            .collect(),
    }
}

fn check_handler(module: Option<&[u8]>, manifest: &AppManifest) -> Result<()> {
    module.map_or(Ok(()), |module| {
        Program::compile(module, !manifest.tasks.is_empty(), None, None).map(drop)
    })
}

/// The folder of an application that the administration page may build. The page
/// knows only its name.
pub struct SourceFolder {
    pub name: String,
    pub path: PathBuf,
}

/// The applications in the folders that the operator allowed, and directly in
/// them. Links are not followed. Blocking.
#[must_use]
pub fn source_folders(limits: &PackagesConfig) -> Vec<SourceFolder> {
    let has_manifest = |path: &Path| {
        path.join(APP_MANIFEST)
            .symlink_metadata()
            .is_ok_and(|file| file.is_file() && !files::is_link(&file))
    };
    let name = |path: &Path| {
        path.file_name()
            .map_or_else(String::new, |name| name.to_string_lossy().into_owned())
    };
    let mut found: Vec<SourceFolder> = Vec::new();
    for allowed in &limits.build_folders {
        if !matches!(files::check_dir(allowed), Ok(true)) {
            continue;
        }
        if has_manifest(allowed) {
            found.push(SourceFolder {
                name: name(allowed),
                path: allowed.clone(),
            });
        }
        for entry in std::fs::read_dir(allowed).into_iter().flatten().flatten() {
            let path = entry.path();
            if matches!(files::check_dir(&path), Ok(true)) && has_manifest(&path) {
                found.push(SourceFolder {
                    name: format!("{}/{}", name(allowed), name(&path)),
                    path,
                });
            }
        }
    }
    // Two allowed folders can have the same name.
    found.sort_by(|left, right| (&left.name, &left.path).cmp(&(&right.name, &right.path)));
    let mut last = String::new();
    let mut count = 1_u32;
    for folder in &mut found {
        if folder.name == last {
            count = count.saturating_add(1);
            folder.name = format!("{} ({count})", folder.name);
        } else {
            last.clone_from(&folder.name);
            count = 1;
        }
    }
    found
}

/// Pack the application in `folder` into `out`. Blocking.
///
/// # Errors
/// Lists everything that would stop the package from being installed.
pub fn build(
    folder: &Path,
    out: &Path,
    limits: &PackagesConfig,
    phase: &Phase,
    cancel: &CancellationToken,
) -> Result<BuiltPackage> {
    let limits = limits.app_limits();
    let mut work = watch(phase, cancel, "Building the package");
    let built = build_app_checked(folder, out, &limits, &mut work, |source| {
        phase("Checking the handler".to_owned(), None);
        check_handler(source.module.as_deref(), &source.manifest).map_err(|error| {
            Problems::one("handler-unusable", "app.toml: module", error.message)
        })?;
        if cancel.is_cancelled() {
            return Err(std::io::Error::other("the build was cancelled").into());
        }
        Ok(())
    })
    .map_err(|error| package_error(cancel, error))?;
    let package = &built.package;
    Ok(BuiltPackage {
        file: built.path,
        bytes: built.bytes,
        package: Box::new(AppPackageView {
            digest: Some(package.digest()),
            size: package.size(),
            files: package.file_count(),
            ..describe(&package.manifest)
        }),
    })
}

/// Check a package file of either kind, or the folder of an application, as the
/// installer would. Blocking.
///
/// # Errors
/// Fails if it cannot be read. One that breaks the rules is not an error here:
/// the inner result lists its problems.
pub fn inspect(
    path: &Path,
    limits: &PackagesConfig,
    phase: &Phase,
    cancel: &CancellationToken,
) -> Result<Result<Inspected, Problems>> {
    let app_limits = limits.app_limits();
    let is_folder = std::fs::metadata(path)
        .map_err(failed("The package could not be read"))?
        .is_dir();
    let plugin_limits = limits.plugin_limits();
    if is_folder && !path.join(PLUGIN_MANIFEST).exists() {
        let folder = AppFolder::open(path, &app_limits);
        return outcome(cancel, folder, |folder| {
            folder.check_programs()?;
            Ok((
                AppPackageView {
                    size: folder.size(),
                    files: folder.file_count(),
                    signature: "not applicable to folders".to_owned(),
                    ..describe(&folder.manifest)
                },
                check_handler(folder.module.as_deref(), &folder.manifest),
            ))
        });
    }
    let mut work = watch(phase, cancel, "Checking the package");
    let package = Package::open(path, &app_limits, &plugin_limits, &mut work);
    drop(work);
    let package = match package {
        Ok(Package::Plugin(package)) => {
            if let Err(error) = manage::check_interface(&package) {
                return Ok(Err(Problems::one(
                    "component-unusable",
                    package.manifest.entry.path(),
                    error.message,
                )));
            }
            return Ok(Ok(Inspected::Plugin(Box::new(manage::inspect(&package)))));
        }
        Ok(Package::App(package)) => Ok(package),
        Err(error) => Err(error),
    };
    phase("Checking the handler".to_owned(), None);
    outcome(cancel, package, |package| {
        Ok((
            AppPackageView {
                digest: Some(package.digest()),
                size: package.size(),
                files: package.file_count(),
                signature: signature_text(package.is_signed(), package.claimed_key_id()),
                ..describe(&package.manifest)
            },
            check_handler(package.module.as_deref(), &package.manifest),
        ))
    })
}

type Described = (AppPackageView, Result<()>);

fn outcome<T>(
    cancel: &CancellationToken,
    opened: Result<T, PackageError>,
    look: impl FnOnce(&T) -> Result<Described, PackageError>,
) -> Result<Result<Inspected, Problems>> {
    match opened.and_then(|found| look(&found)) {
        Ok((view, Ok(()))) => Ok(Ok(Inspected::App(Box::new(view)))),
        Ok((_, Err(error))) => Ok(Err(Problems::one(
            "handler-unusable",
            "app.toml: module",
            error.message,
        ))),
        Err(PackageError::Invalid(problems)) => Ok(Err(problems)),
        Err(error) => Err(package_error(cancel, error)),
    }
}
