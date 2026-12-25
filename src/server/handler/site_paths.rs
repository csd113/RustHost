//! # Handler Path Helpers

use std::{
    collections::BTreeSet,
    fmt::Write as _,
    path::{Path, PathBuf},
    sync::Arc,
};

use super::CustomErrorPage;
use crate::app::site_folder::is_package;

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
    resolved
        .strip_prefix(root)
        .unwrap_or(resolved)
        .components()
        .any(|c| {
            matches!(c, std::path::Component::Normal(name)
                if name.to_str().is_some_and(|s| s.starts_with('.')))
        })
}

/// Whether this is an application package directly in the site folder. One is
/// there to be installed, and holds private files. Elsewhere it is a download.
fn is_dropped_package(resolved: &Path, root: &Path) -> bool {
    resolved.parent() == Some(root)
        && resolved
            .file_name()
            .and_then(|name| name.to_str())
            .is_some_and(is_package)
}

#[derive(Debug, PartialEq)]
pub(super) enum Resolved {
    File(PathBuf),
    NotFound,
    Fallback,
    Forbidden,
    DirectoryListing(PathBuf),
    Redirect(String),
    CustomError(Arc<CustomErrorPage>),
}

pub(super) struct ResolveOptions<'a> {
    pub canonical_root: &'a Path,
    pub url_path: &'a str,
    pub index_file: &'a str,
    pub dir_listing: bool,
    pub expose_dotfiles: bool,
    pub spa_routing: bool,
    pub error_404_page: Option<Arc<CustomErrorPage>>,
}

#[must_use]
pub(super) fn resolve_path(opts: &ResolveOptions<'_>) -> Resolved {
    let ResolveOptions {
        canonical_root,
        url_path,
        index_file,
        dir_listing,
        expose_dotfiles,
        spa_routing,
        error_404_page,
    } = opts;
    let dir_listing = *dir_listing;
    let expose_dotfiles = *expose_dotfiles;
    let spa_routing = *spa_routing;

    if !expose_dotfiles {
        for component in Path::new(url_path).components() {
            if let std::path::Component::Normal(name) = component
                && name.to_str().is_some_and(|s| s.starts_with('.'))
            {
                return Resolved::Forbidden;
            }
        }
    }

    let relative = url_path.trim_start_matches('/');
    let candidate = canonical_root.join(relative);

    let target = if candidate.is_dir() {
        let Ok(canonical_dir) = candidate.canonicalize() else {
            return Resolved::Fallback;
        };
        if !canonical_dir.starts_with(canonical_root)
            || (!expose_dotfiles && resolved_path_has_dotfile(&canonical_dir, canonical_root))
        {
            return Resolved::Forbidden;
        }
        if !url_path.ends_with('/') {
            return Resolved::Redirect(format!("{}/", encode_url_path(url_path)));
        }
        let idx = canonical_dir.join(index_file);
        if idx.exists() {
            idx
        } else if dir_listing {
            return Resolved::DirectoryListing(canonical_dir);
        } else {
            return Resolved::Fallback;
        }
    } else {
        candidate
    };

    let Ok(canonical) = target.canonicalize() else {
        if !canonical_root.exists() {
            return Resolved::Fallback;
        }
        let normalized = normalize_path(&target);
        return if normalized.starts_with(canonical_root) {
            resolve_not_found(
                canonical_root,
                index_file,
                spa_routing,
                expose_dotfiles,
                error_404_page.as_ref(),
            )
        } else {
            Resolved::Forbidden
        };
    };

    if !canonical.starts_with(canonical_root) || is_dropped_package(&canonical, canonical_root) {
        return Resolved::Forbidden;
    }

    if !expose_dotfiles && resolved_path_has_dotfile(&canonical, canonical_root) {
        return Resolved::Forbidden;
    }

    Resolved::File(canonical)
}

fn resolve_not_found(
    canonical_root: &Path,
    index_file: &str,
    spa_routing: bool,
    expose_dotfiles: bool,
    error_404_page: Option<&Arc<CustomErrorPage>>,
) -> Resolved {
    if spa_routing {
        let spa_index = canonical_root.join(index_file);
        if spa_index.exists() {
            match spa_index.canonicalize() {
                Ok(resolved)
                    if resolved.starts_with(canonical_root)
                        && (expose_dotfiles
                            || !resolved_path_has_dotfile(&resolved, canonical_root)) =>
                {
                    return Resolved::File(resolved);
                }
                Ok(resolved) => {
                    log::warn!(
                        "Refusing SPA fallback outside the site root or into a hidden path: {}",
                        resolved.display()
                    );
                    return Resolved::Forbidden;
                }
                Err(_) => {
                    return Resolved::NotFound;
                }
            }
        }
    }

    if let Some(page) = error_404_page {
        return Resolved::CustomError(Arc::clone(page));
    }
    Resolved::NotFound
}

pub(super) fn build_directory_listing(
    dir: &Path,
    url_path: &str,
    expose_dotfiles: bool,
) -> std::io::Result<String> {
    let mut items = String::new();
    let mut truncated = false;

    {
        let mut names = BTreeSet::new();
        for entry in std::fs::read_dir(dir)? {
            let Ok(name) = entry?.file_name().into_string() else {
                continue;
            };
            if (!expose_dotfiles && name.starts_with('.')) || (url_path == "/" && is_package(&name))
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
pub(super) fn percent_decode(input: &str) -> String {
    use percent_encoding::percent_decode_str;

    percent_decode_str(input)
        .decode_utf8()
        .ok()
        .and_then(|decoded| {
            if decoded.contains('\0') {
                None
            } else {
                Some(decoded.into_owned())
            }
        })
        .unwrap_or_else(|| input.to_owned())
}

#[cfg(test)]
#[path = "../../../tests/unit/server/handler/site_paths.rs"]
mod tests;
