//! Keep the public generation disjoint from every private root, even before
//! first-run setup has created the directories.

use std::{
    io,
    path::{Component, Path, PathBuf},
};

use super::{files, layout};
use crate::{AppError, Result, host::config::Config};

const PRIVATE: [&str; 5] = ["runtime", "plugins", "app-data", "settings.toml", "backups"];

/// A standalone server may point directly at a public site, but must never
/// descend through an instance root or start inside one of its private trees.
/// Both paths are canonical. Recheck on access because an instance can be
/// created below an already running folder server.
pub fn standalone_directory(root: &Path, dir: &Path) -> bool {
    if !dir.starts_with(root) {
        return false;
    }
    for data in dir.ancestors() {
        if !data.starts_with(root) {
            let Some(Component::Normal(first)) = root
                .strip_prefix(data)
                .ok()
                .and_then(|path| path.components().next())
            else {
                return false;
            };
            if !PRIVATE.iter().any(|name| first.eq_ignore_ascii_case(*name)) {
                continue;
            }
        }
        match layout::instance_lock(data).symlink_metadata() {
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::NotFound | io::ErrorKind::NotADirectory
                ) => {}
            Ok(_) | Err(_) => return false,
        }
    }
    true
}

pub fn site_name(name: &str) -> bool {
    !name.is_empty()
        && !name.contains(['\0', '\\', ':'])
        && !name.ends_with(['.', ' '])
        && Path::new(name).file_name() == Some(name.as_ref())
        && !PRIVATE.iter().any(|reserved| {
            name.chars()
                .flat_map(char::to_uppercase)
                .eq(reserved.chars().map(|ch| ch.to_ascii_uppercase()))
        })
}

/// Resolve the longest existing prefix. A dangling link is an error, never
/// mistaken for a directory the host can safely create.
pub fn resolve(path: &Path) -> io::Result<PathBuf> {
    let absolute = std::path::absolute(path)?;
    for ancestor in absolute.ancestors() {
        match ancestor.symlink_metadata() {
            Ok(metadata) => {
                let tail = absolute.strip_prefix(ancestor).map_err(io::Error::other)?;
                if tail
                    .components()
                    .any(|component| !matches!(component, Component::Normal(_)))
                {
                    return Err(io::Error::other("ambiguous path under a missing directory"));
                }
                let mut path = match ancestor.canonicalize() {
                    // A connecting client can see a run directory just
                    // before startup removes it. Only a vanished entry
                    // counts as absent. Never accept a dangling link.
                    Err(error)
                        if error.kind() == io::ErrorKind::NotFound
                            && !files::is_link(&metadata)
                            && matches!(ancestor.symlink_metadata(), Err(gone) if gone.kind() == io::ErrorKind::NotFound) =>
                    {
                        continue;
                    }
                    result => result?,
                };
                if !tail.as_os_str().is_empty() {
                    path.push(tail);
                }
                return Ok(path);
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(error),
        }
    }
    Err(io::Error::other("cannot resolve path"))
}

// Compare components, including names which do not exist yet on a
// case-insensitive volume. Existing aliases have already been resolved.
fn overlaps(a: &Path, b: &Path) -> bool {
    a.components()
        .zip(b.components())
        .all(|(a, b)| a == b || a.as_os_str().eq_ignore_ascii_case(b.as_os_str()))
}

fn reject_overlap(site: &Path, private: &Path) -> Result<()> {
    if overlaps(site, private) || overlaps(site, &resolve(private)?) {
        return Err(AppError::ConfigLoad(
            "the site directory overlaps private RustHost files".into(),
        ));
    }
    Ok(())
}

/// An absent site and a new private directory can have two different
/// spellings of the same name on a case- or normalization-insensitive volume.
/// With neither entry present the filesystem cannot disambiguate them. Require
/// an existing directory at the first non-ASCII difference before creating
/// either path. Fixed private roots have separate, reserved ASCII names.
fn check_missing(site: &Path, private: &Path) -> Result<()> {
    let private = resolve(private)?;
    for (index, (left, right)) in site.components().zip(private.components()).enumerate() {
        if left == right || left.as_os_str().eq_ignore_ascii_case(right.as_os_str()) {
            continue;
        }
        if !left.as_os_str().is_ascii() || !right.as_os_str().is_ascii() {
            let prefix = |path: &Path| path.components().take(index + 1).collect::<PathBuf>();
            if !prefix(site).try_exists()? && !prefix(&private).try_exists()? {
                return Err(AppError::ConfigLoad(
                    "cannot distinguish the missing site and private paths. Create the site directory first".into(),
                ));
            }
        }
        break;
    }
    Ok(())
}

/// Validate the exact configuration used for this generation. No writes,
/// directory creation or changes of permissions are allowed during preflight.
pub fn site(data: &Path, config: &Config, settings: &Path) -> Result<PathBuf> {
    if !site_name(&config.site.directory) {
        return Err(AppError::ConfigLoad(
            "invalid managed site directory".into(),
        ));
    }
    let data = resolve(data)?;
    let configured = layout::site_root(&data, config);
    let site = resolve(&configured)?;
    files::check_dir(&layout::runtime_root(&data))?;
    let site_exists = site.try_exists()?;
    if !site.starts_with(&data) || site == data || (site_exists && !site.is_dir()) {
        return Err(AppError::ConfigLoad(
            "the managed site must be a separate directory inside the data directory".into(),
        ));
    }
    for name in PRIVATE {
        reject_overlap(&site, &data.join(name))?;
    }
    let runtime = layout::runtime_root(&data);
    for (name, children) in [
        ("control", &[][..]),
        ("logs", &["plugins"]),
        ("tls", &["dev"]),
        ("admin", &["uploads"]),
        (
            "app",
            &["cache", "staging", "rollback", "removed", "imported"],
        ),
        ("plugins", &["run", "staging"]),
        ("jobs", &[]),
    ] {
        let parent = runtime.join(name);
        reject_overlap(&site, &parent)?;
        if parent.is_dir() {
            for child in children {
                reject_overlap(&site, &parent.join(child))?;
            }
        }
    }
    let log = data.join(&config.logging.file);
    if !site_exists {
        check_missing(&site, settings)?;
        check_missing(&site, &log)?;
    }
    for path in [
        settings,
        &log,
        &layout::access_log(&data),
        &layout::instance_lock(&data),
        &layout::runtime_root(&data).join("backup.lock"),
        &layout::app_log(&data),
    ] {
        reject_overlap(&site, path)?;
        files::check_private_file(path)?;
    }
    if let Some(manual) = &config.tls.manual_cert {
        let key = data.join(&manual.key_path);
        if !site_exists {
            check_missing(&site, &key)?;
        }
        reject_overlap(&site, &key)?;
        files::check_private_file(&resolve(&key)?)?;
    }
    Ok(site)
}
