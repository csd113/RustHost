//! Locations inside the data directory that `RustHost` manages itself.
//!
//! Operators edit `settings.toml` and `site/`. Everything below `runtime/` is
//! private to `RustHost` and is never served.

use std::path::{Path, PathBuf};

use crate::config::Config;

pub fn runtime_root(data_dir: &Path) -> PathBuf {
    data_dir.join("runtime")
}

/// Holds the onion service identity. Losing it changes the onion address.
pub fn tor_state(data_dir: &Path) -> PathBuf {
    runtime_root(data_dir).join("tor/arti_state")
}

/// Downloaded Tor directory data; safe to rebuild.
pub fn tor_cache(data_dir: &Path) -> PathBuf {
    runtime_root(data_dir).join("tor/arti_cache")
}

/// Self-signed development certificate and key.
pub fn dev_tls(data_dir: &Path) -> PathBuf {
    runtime_root(data_dir).join("tls/dev")
}

pub fn access_log(data_dir: &Path) -> PathBuf {
    runtime_root(data_dir).join("logs/access.log")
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
