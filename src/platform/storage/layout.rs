//! Locations inside the data directory that `RustHost` manages itself.
//!
//! Operators edit `settings.toml` and `site/`. Everything below `runtime/` is
//! private to `RustHost` and is never served.

use std::path::{Path, PathBuf};

use crate::host::config::Config;

pub fn runtime_root(data_dir: &Path) -> PathBuf {
    data_dir.join("runtime")
}

/// Self-signed development certificate and key.
pub fn dev_tls(data_dir: &Path) -> PathBuf {
    runtime_root(data_dir).join("tls/dev")
}

pub fn access_log(data_dir: &Path) -> PathBuf {
    runtime_root(data_dir).join("logs/access.log")
}

/// Held while an instance runs, so two processes cannot share the directory.
pub fn instance_lock(data_dir: &Path) -> PathBuf {
    runtime_root(data_dir).join("instance.lock")
}

/// Where the command line finds a running instance.
pub fn control(data_dir: &Path) -> PathBuf {
    runtime_root(data_dir).join("control")
}

/// One folder for each plugin: its package, settings, secrets and state.
pub fn plugins(data_dir: &Path) -> PathBuf {
    data_dir.join("plugins")
}

/// Staged packages, sources and cached catalogues.
pub fn plugin_cache(data_dir: &Path) -> PathBuf {
    runtime_root(data_dir).join("plugins")
}

pub fn plugin_log(data_dir: &Path, id: &str) -> PathBuf {
    runtime_root(data_dir)
        .join("logs/plugins")
        .join(format!("{id}.log"))
}

/// One folder for each running job, emptied at startup.
pub fn jobs(data_dir: &Path) -> PathBuf {
    runtime_root(data_dir).join("jobs")
}

pub fn site_root(data_dir: &Path, config: &Config) -> PathBuf {
    data_dir.join(&config.site.directory)
}

/// Directory of the operator-configured server log.
pub fn log_dir(data_dir: &Path, config: &Config) -> PathBuf {
    data_dir
        .join(&config.logging.file)
        .parent()
        .map_or_else(|| data_dir.to_path_buf(), Path::to_path_buf)
}

/// Why a configured path cannot be used inside the data directory, if so.
/// Links are a separate question, answered when the path is resolved.
pub fn relative_path_problem(path: &str) -> Option<&'static str> {
    use std::path::Component;

    let mut problem = None;
    for component in Path::new(path).components() {
        match component {
            Component::Prefix(_) | Component::RootDir => {
                return Some("must not be an absolute path");
            }
            Component::ParentDir => problem = Some("must not contain '..' components"),
            Component::CurDir | Component::Normal(_) => {}
        }
    }
    problem
}

/// The record of an activated application, its journal and compiled code.
pub fn app_runtime(data_dir: &Path) -> PathBuf {
    runtime_root(data_dir).join("app")
}

/// Database, files, settings and secrets of one application.
pub fn app_data(data_dir: &Path, id: &str) -> PathBuf {
    data_dir.join("app-data").join(id)
}

/// The administrator account, and files uploaded on the administration page.
pub fn admin(data_dir: &Path) -> PathBuf {
    runtime_root(data_dir).join("admin")
}

pub fn app_log(data_dir: &Path) -> PathBuf {
    runtime_root(data_dir).join("logs/app.log")
}
