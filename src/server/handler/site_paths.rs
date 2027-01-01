//! # Handler Path Helpers

use std::{
    borrow::Cow,
    collections::BTreeSet,
    fmt::Write as _,
    path::{Path, PathBuf},
    sync::Arc,
};

use super::CustomErrorPage;
use crate::platform::storage::managed::standalone_directory;
use crate::{app::lifecycle::site_folder::is_package, server::site::SiteSnapshot};

const MAX_DIRECTORY_LISTING_ENTRIES: usize = 512;

fn normalize_path(path: &Path) -> PathBuf {
    let mut stack: Vec<std::path::Component<'_>> = Vec::new();
    for component in path.components() {
        match component {
            std::path::Component::ParentDir => {
                if matches!(stack.last(), Some(std::path::Component::Normal(_))) {
                    stack.pop();
                }
            }
            std::path::Component::CurDir => {}
            c => stack.push(c),
        }
    }
    stack.iter().collect()
}

fn resolved_path_has_dotfile(resolved: &Path, root: &Path) -> bool {
    has_dotfile(resolved.strip_prefix(root).unwrap_or(resolved))
}

fn has_dotfile(path: &Path) -> bool {
    path.components().any(|c| {
        matches!(c, std::path::Component::Normal(name)
            if name.to_str().is_some_and(|s| s.starts_with('.')))
    })
}

fn public_file(site: &SiteSnapshot, path: &Path) -> bool {
    crate::server::site::is_public_path(path, &site.canonical_root)
        && (site.routing.expose_dotfiles || !resolved_path_has_dotfile(path, &site.canonical_root))
}

#[derive(Debug, PartialEq)]
pub(super) enum Resolved {
    File(PathBuf),
    NotFound,
    Fallback,
    Forbidden,
    DirectoryListing(String),
    Redirect(String),
    CustomError(Arc<CustomErrorPage>),
}

pub(super) fn resolve_path(site: &SiteSnapshot, url_path: &str) -> std::io::Result<Resolved> {
    let canonical_root = site.canonical_root.as_ref();
    let expose_dotfiles = site.routing.expose_dotfiles;

    if !expose_dotfiles && has_dotfile(Path::new(url_path)) {
        return Ok(Resolved::Forbidden);
    }

    let relative = url_path.trim_start_matches('/');
    let candidate = canonical_root.join(relative);

    let target = if candidate.is_dir() {
        let Ok(canonical_dir) = candidate.canonicalize() else {
            return Ok(Resolved::Fallback);
        };
        if !canonical_dir.starts_with(canonical_root)
            || (!site.managed && !standalone_directory(canonical_root, &canonical_dir))
            || (!expose_dotfiles && resolved_path_has_dotfile(&canonical_dir, canonical_root))
        {
            return Ok(Resolved::Forbidden);
        }
        if !url_path.ends_with('/') {
            return Ok(Resolved::Redirect(format!(
                "{}/",
                encode_url_path(url_path)
            )));
        }
        let idx = canonical_dir.join(&site.routing.index_file);
        if idx.exists() {
            idx
        } else if site.routing.dir_listing {
            return build_directory_listing(
                &canonical_dir,
                url_path,
                expose_dotfiles,
                (!site.managed).then_some(canonical_root),
            )
            .map(Resolved::DirectoryListing);
        } else if relative.is_empty() {
            return Ok(Resolved::Fallback);
        } else {
            return Ok(resolve_not_found(site));
        }
    } else {
        candidate
    };

    let Ok(canonical) = target.canonicalize() else {
        if !canonical_root.exists() {
            return Ok(Resolved::Fallback);
        }
        let normalized = normalize_path(&target);
        return Ok(if normalized.starts_with(canonical_root) {
            resolve_not_found(site)
        } else {
            Resolved::Forbidden
        });
    };

    if !public_file(site, &canonical) {
        return Ok(Resolved::Forbidden);
    }

    Ok(Resolved::File(canonical))
}

fn resolve_not_found(site: &SiteSnapshot) -> Resolved {
    if site.routing.spa_routing {
        let canonical_root = site.canonical_root.as_ref();
        let spa_index = canonical_root.join(&site.routing.index_file);
        if spa_index.exists() {
            match spa_index.canonicalize() {
                Ok(resolved) if public_file(site, &resolved) => return Resolved::File(resolved),
                Ok(_) => {
                    log::warn!("Refusing a private or out-of-site SPA fallback");
                    return Resolved::Forbidden;
                }
                Err(_) => {
                    return Resolved::NotFound;
                }
            }
        }
    }

    if let Some(page) = &site.error_404_page {
        return Resolved::CustomError(Arc::clone(page));
    }
    Resolved::NotFound
}

fn build_directory_listing(
    dir: &Path,
    url_path: &str,
    expose_dotfiles: bool,
    standalone: Option<&Path>,
) -> std::io::Result<String> {
    let mut items = String::new();
    let mut truncated = false;

    {
        let mut names = BTreeSet::new();
        for entry in std::fs::read_dir(dir)? {
            let entry = entry?;
            let Ok(name) = entry.file_name().into_string() else {
                continue;
            };
            if (!expose_dotfiles && name.starts_with('.')) || (url_path == "/" && is_package(&name))
            {
                continue;
            }

            if let Some(root) = standalone
                && !entry.file_type().is_ok_and(|kind| kind.is_file())
                && !entry.path().canonicalize().is_ok_and(|path| {
                    let dir = if path.is_dir() {
                        Some(path.as_path())
                    } else {
                        path.parent()
                    };
                    dir.is_some_and(|dir| standalone_directory(root, dir))
                })
            {
                continue;
            }

            if names.len() < MAX_DIRECTORY_LISTING_ENTRIES {
                names.insert(name);
                continue;
            }

            truncated = true;
            let should_replace = names.last().is_some_and(|largest| name < *largest);
            if should_replace {
                names.pop_last();
                names.insert(name);
            }
        }

        let encoded_base = encode_url_path(url_path);
        let base = html_escape(encoded_base.trim_end_matches('/'));
        for name in names {
            let encoded_name = percent_encoding::utf8_percent_encode(&name, COMPONENT_ESCAPES);
            let escaped_name = html_escape(&name);
            writeln!(
                items,
                "  <li><a href=\"{base}/{encoded_name}\">{escaped_name}</a></li>"
            )
            .map_err(std::io::Error::other)?;
        }
    }

    let escaped_path = html_escape(url_path);
    Ok(format!(
        r#"<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <title>Index of {escaped_path}</title>
  <style>
    body {{ font-family: system-ui, sans-serif; max-width: 700px;
            margin: 2rem auto; padding: 0 1rem; }}
    li   {{ line-height: 1.8; }}
  </style>
</head>
<body>
  <h2>Index of {escaped_path}</h2>
  {truncation_notice}
  <ul>
{items}  </ul>
</body>
</html>
"#,
        truncation_notice = if truncated {
            "<p>Directory listing truncated to the first 512 entries.</p>"
        } else {
            ""
        }
    ))
}

fn html_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#x27;"),
            c => out.push(c),
        }
    }
    out
}

const COMPONENT_ESCAPES: &percent_encoding::AsciiSet = &percent_encoding::NON_ALPHANUMERIC
    .remove(b'-')
    .remove(b'.')
    .remove(b'_')
    .remove(b'~');

/// Encode a decoded filesystem URL path with exactly one leading slash so it
/// cannot become a scheme-relative redirect or reinterpret filename delimiters.
fn encode_url_path(path: &str) -> String {
    const ESCAPES: &percent_encoding::AsciiSet = &COMPONENT_ESCAPES.remove(b'/');
    format!(
        "/{}",
        percent_encoding::utf8_percent_encode(path.trim_start_matches('/'), ESCAPES)
    )
}

#[must_use]
pub(super) fn percent_decode(input: &str) -> Cow<'_, str> {
    percent_encoding::percent_decode_str(input)
        .decode_utf8()
        .ok()
        .filter(|decoded| !decoded.contains('\0'))
        .unwrap_or(Cow::Borrowed(input))
}

#[cfg(test)]
#[path = "../../tests/unit/server/handler/site_paths.rs"]
mod tests;
