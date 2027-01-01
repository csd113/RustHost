//! The active site generation compared with the files now on disk.

use std::{
    collections::VecDeque,
    path::{Path, PathBuf},
    time::SystemTime,
};

use time::macros::format_description;

use crate::{
    host::{
        config::Config,
        runtime::status::{ActiveSite, RuntimeStatus},
    },
    platform::{os::local_time, storage::layout},
    server::site::{configured_error_pages, error_page, favicon::FaviconKind},
};

const SAMPLE_LIMIT: usize = 5_000;

pub struct SiteReport {
    pub active: Option<ActiveSite>,
    pub candidate_root: PathBuf,
    pub checked_at: String,
    pub primary_files: Vec<PrimaryFile>,
    pub summary: StaticSummary,
    pub warnings: Vec<String>,
}

pub struct PrimaryFile {
    pub purpose: &'static str,
    pub name: String,
    pub state: FileState,
}

pub enum FileState {
    Present {
        size: u64,
        modified: Option<SystemTime>,
    },
    Missing,
    Unusable(&'static str),
}

/// File kinds found below the site root.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct StaticSummary {
    pub html: u64,
    pub css: u64,
    pub js: u64,
    pub images: u64,
    pub other: u64,
    /// Entries that could not be read and so are missing from the counts.
    pub unreadable: u64,
    /// Counting stopped at the sample limit.
    pub truncated: bool,
}

pub fn collect(config: &Config, status: &RuntimeStatus, data_dir: &Path) -> SiteReport {
    let candidate_root = layout::site_root(data_dir, config);
    let canonical = candidate_root.canonicalize().ok();
    let mut warnings = Vec::new();
    if canonical.is_none() {
        warnings.push("The site directory is unavailable; a reload would fail.".to_owned());
    }
    if let (Some(active), Some(candidate)) = (&status.site, &canonical)
        && active.root.as_ref() != candidate
    {
        warnings
            .push("The site directory now points somewhere else; reload to serve it.".to_owned());
    }
    let primary_files = canonical
        .as_deref()
        .map_or_default(|root| primary_files(root, config, &mut warnings));
    let summary = summarize(&candidate_root, canonical.as_deref());
    if summary.truncated {
        warnings.push(format!(
            "Only the first {SAMPLE_LIMIT} entries were counted; the summary is partial."
        ));
    }
    if summary.unreadable > 0 {
        warnings.push(format!(
            "{} entries could not be read; the summary is partial.",
            summary.unreadable
        ));
    }
    SiteReport {
        active: status.site.clone(),
        candidate_root,
        checked_at: local_time::now()
            .format(format_description!("[hour]:[minute]:[second]"))
            .unwrap_or_else(|_error| "an unknown time".to_owned()),
        primary_files,
        summary,
        warnings,
    }
}

fn primary_files(root: &Path, config: &Config, warnings: &mut Vec<String>) -> Vec<PrimaryFile> {
    let mut files = Vec::with_capacity(5);
    let mut push = |purpose, name: &str| {
        files.push(PrimaryFile {
            purpose,
            name: name.to_owned(),
            state: inspect(root, &root.join(name)),
        });
    };
    push("Index", &config.site.index_file);
    for (setting, page, status) in configured_error_pages(&config.site) {
        if let Some(page) = page {
            push(setting, page);
            if let Err(problem) = error_page::load(root, page, status) {
                warnings.push(format!(
                    "A reload would fail: {setting} page {page} cannot be used: {problem}."
                ));
            }
        }
    }
    let favicon = Path::new(&config.site.favicon);
    let route = FaviconKind::from_extension(favicon).map_or("Favicon", FaviconKind::route);
    push(route, &config.site.favicon);
    push("Robots", "robots.txt");
    files
}

fn inspect(root: &Path, path: &Path) -> FileState {
    let resolved = match path.canonicalize() {
        Ok(resolved) => resolved,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return FileState::Missing,
        Err(_) => return FileState::Unusable("unreadable"),
    };
    if !resolved.starts_with(root) {
        return FileState::Unusable("outside the site directory");
    }
    match resolved.metadata() {
        Ok(metadata) if metadata.is_file() => FileState::Present {
            size: metadata.len(),
            modified: metadata.modified().ok(),
        },
        Ok(_) => FileState::Unusable("not a file"),
        Err(_) => FileState::Unusable("unreadable"),
    }
}

/// One line about the configured favicon for text reports.
pub fn favicon_label(config: &Config, data_dir: &Path) -> String {
    let configured = Path::new(&config.site.favicon);
    let route = FaviconKind::from_extension(configured).map_or("no route", FaviconKind::route);
    let state = layout::site_root(data_dir, config)
        .canonicalize()
        .map_or(FileState::Missing, |root| {
            inspect(&root, &root.join(configured))
        });
    let state = match state {
        FileState::Present {
            size: _,
            modified: _,
        } => "present",
        FileState::Missing => "missing",
        FileState::Unusable(reason) => reason,
    };
    format!("{} at {route} ({state})", configured.display())
}

fn summarize(root: &Path, canonical: Option<&Path>) -> StaticSummary {
    let mut summary = StaticSummary::default();
    let mut queue = VecDeque::from([root.to_path_buf()]);
    let mut visited = 0usize;
    while let Some(directory) = queue.pop_front() {
        let Ok(entries) = std::fs::read_dir(&directory) else {
            summary.unreadable = summary.unreadable.saturating_add(1);
            continue;
        };
        for entry in entries {
            if visited >= SAMPLE_LIMIT {
                summary.truncated = true;
                return summary;
            }
            visited = visited.saturating_add(1);
            let Ok((path, kind)) =
                entry.and_then(|entry| entry.file_type().map(|kind| (entry.path(), kind)))
            else {
                summary.unreadable = summary.unreadable.saturating_add(1);
                continue;
            };
            if kind.is_dir() {
                queue.push_back(path);
            } else if kind.is_file()
                || canonical.is_some_and(|root| {
                    matches!(
                        inspect(root, &path),
                        FileState::Present {
                            size: _,
                            modified: _
                        }
                    )
                })
            {
                summary.count(&path);
            }
        }
    }
    summary
}

impl StaticSummary {
    fn count(&mut self, path: &Path) {
        let extension = path
            .extension()
            .and_then(|extension| extension.to_str())
            .map(str::to_ascii_lowercase);
        let kind = match extension.as_deref() {
            Some("html" | "htm") => &mut self.html,
            Some("css") => &mut self.css,
            Some("js" | "mjs" | "cjs") => &mut self.js,
            Some("png" | "jpg" | "jpeg" | "gif" | "webp" | "svg" | "ico" | "avif") => {
                &mut self.images
            }
            _ => &mut self.other,
        };
        *kind = kind.saturating_add(1);
    }
}
