//! The folder `site/` as a whole: what is in it, and replacing it.
//!
//! Each step is a rename, so that a crash leaves either the old folder or the
//! new one. [`Places::restore`] can be repeated if it is interrupted.

use std::{
    fs, io,
    path::{Component, Path, PathBuf},
};

use rusthost_package::app::{EXTENSION, edits, is_clutter};

use super::{
    record::{Dropped, OldCode, SiteStep},
    views::SetAside,
};
use crate::{
    lifecycle::PLACEHOLDER_HTML,
    plugins::remove_dir,
    storage::{files, private_dir::restrict_to_owner},
};

/// Name of the old folder below `runtime/app/rollback/`.
const OLD: &str = "site";
/// Name of the new folder there, after an undo.
const DISPLACED: &str = "discarded";
const INDEX: &str = "index.html";

/// What an operator put into `site/`.
#[derive(Debug, PartialEq, Eq)]
pub enum Content {
    /// At most the untouched placeholder.
    Empty,
    /// Only package files, next to at most the placeholder.
    Packages(Vec<String>),
    Other,
}

/// Whether a name in the root of `site/` is one of a package, which is never
/// served there.
pub fn is_package(name: &str) -> bool {
    Path::new(name)
        .extension()
        .is_some_and(|extension| extension.eq_ignore_ascii_case(EXTENSION))
}

/// A portable leaf name, for both the original drop and any restored journal.
pub fn drop_name(name: &str) -> bool {
    is_package(name)
        && Path::new(name).file_name() == Some(name.as_ref())
        && !name.contains(['/', '\\', ':'])
        && !name.chars().any(char::is_control)
}

/// Package files directly in the folder.
pub fn packages(root: &Path) -> io::Result<Vec<String>> {
    let mut found = Vec::new();
    for entry in entries(root)? {
        let entry = entry?;
        if let Ok(name) = entry.file_name().into_string()
            && is_package(&name)
        {
            found.push(name);
        }
    }
    found.sort();
    Ok(found)
}

/// Look at the folder. This ends with the first file that is content.
pub fn content(root: &Path) -> io::Result<Content> {
    for entry in entries(root)? {
        if is_content(&entry?)? {
            return Ok(Content::Other);
        }
    }
    let packages = packages(root)?;
    Ok(if packages.is_empty() {
        Content::Empty
    } else {
        Content::Packages(packages)
    })
}

/// A missing folder has no entries.
fn entries(root: &Path) -> io::Result<impl Iterator<Item = io::Result<fs::DirEntry>>> {
    let entries = match fs::read_dir(root) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => None,
        entries => Some(entries?),
    };
    Ok(entries.into_iter().flatten())
}

fn is_content(entry: &fs::DirEntry) -> io::Result<bool> {
    let Ok(name) = entry.file_name().into_string() else {
        return Ok(true);
    };
    if !entry.file_type()?.is_file() {
        return Ok(true);
    }
    if is_clutter(&name) || is_package(&name) {
        return Ok(false);
    }
    let size = u64::try_from(PLACEHOLDER_HTML.len()).unwrap_or(u64::MAX);
    Ok(name != INDEX
        || entry.metadata()?.len() != size
        || fs::read(entry.path())? != PLACEHOLDER_HTML.as_bytes())
}

/// Whether folders can be moved between `site/` and `other`.
///
/// # Errors
/// Says why not.
pub fn check_movable(root: &Path, other: &Path) -> Result<(), String> {
    let unreadable = |error: io::Error| format!("the site folder cannot be read: {error}");
    if fs::symlink_metadata(root).map_err(unreadable)?.is_symlink() {
        return Err(
            "the site folder is a link to another place, so it cannot be replaced in one step; \
             put a folder there"
                .to_owned(),
        );
    }
    if is_same_disk(root, other).map_err(unreadable)? {
        return Ok(());
    }
    Err(format!(
        "the site folder is on another filesystem than {}, so it cannot be replaced in one step; \
         keep the whole data directory on one",
        other.display()
    ))
}

#[cfg(unix)]
fn is_same_disk(left: &Path, right: &Path) -> io::Result<bool> {
    use std::os::unix::fs::MetadataExt as _;
    Ok(fs::metadata(left)?.dev() == fs::metadata(right)?.dev())
}

#[cfg(not(unix))]
fn is_same_disk(left: &Path, right: &Path) -> io::Result<bool> {
    let drive = |path: &Path| -> io::Result<Option<std::ffi::OsString>> {
        let path = path.canonicalize()?;
        Ok(path
            .components()
            .next()
            .map(|part| part.as_os_str().to_owned()))
    };
    Ok(drive(left)? == drive(right)?)
}

/// The folders between which [`Self::replace`] and [`Self::restore`] move code.
pub struct Places<'a> {
    pub site: &'a Path,
    /// `runtime/app/`.
    pub runtime: &'a Path,
}

impl Places<'_> {
    fn rollback(&self) -> PathBuf {
        self.runtime.join("rollback")
    }

    fn imported(&self, dropped: &Dropped) -> PathBuf {
        self.runtime.join("imported").join(&dropped.kept_as)
    }

    pub fn drop_location(&self, dropped: &Dropped) -> io::Result<PathBuf> {
        let old = self.rollback().join(OLD);
        let original = if exists(&old)? { &old } else { self.site };
        let source = self.imported(dropped);
        let destination = original.join(&dropped.name);
        files::check_private_file(&source)?;
        files::check_private_file(&destination)?;
        match (exists(&source)?, exists(&destination)?) {
            (true, false) => Ok(source),
            (false, true) => Ok(destination),
            _ => Err(io::Error::other("ambiguous dropped package in the journal")),
        }
    }

    fn check_folders(&self) -> io::Result<()> {
        for path in [
            self.runtime.to_owned(),
            self.rollback(),
            self.rollback().join(OLD),
            self.rollback().join(DISPLACED),
            self.runtime.join("imported"),
            self.runtime.join("removed"),
            self.site.to_owned(),
        ] {
            files::check_dir(&path)?;
        }
        Ok(())
    }

    /// Check both ends of every possible move *before* undo restores any
    /// database or owner. A crash can leave either end of a rename present.
    /// Returns whether a site swap has been reached, which requires any
    /// database snapshot to have finished first.
    pub fn preflight(&self, step: &SiteStep, new: &OldCode, committed: bool) -> io::Result<bool> {
        self.check_folders()?;
        let old = self.rollback().join(OLD);
        let displaced = self.rollback().join(DISPLACED);
        let has_old = exists(&old)?;
        if has_old {
            step.original.verify(&old)?;
        } else if !committed {
            // Without this check, a missing rollback copy can turn a new
            // application into a static folder with all its private files.
            step.original.verify(self.site)?;
        }
        if committed {
            if exists(&displaced)? {
                return Err(io::Error::other("unexpected discarded site after commit"));
            }
            return Ok(true);
        }
        for folder in [Some(displaced.as_path()), has_old.then_some(self.site)]
            .into_iter()
            .flatten()
        {
            if exists(folder)? {
                let edits = changes(folder, new)?;
                vacant(&self.runtime.join("removed"), &step.aside, edits.as_deref())?;
            }
        }
        Ok(has_old || exists(&displaced)?)
    }

    pub fn check_rollback(&self, has_site: bool, has_snapshot: bool) -> io::Result<()> {
        for entry in fs::read_dir(self.rollback())? {
            let name = entry?.file_name();
            let Some(name) = name.to_str() else {
                return Err(io::Error::other("unexpected file in the rollback folder"));
            };
            let expected = name == super::record::RECEIPT
                || (has_site && matches!(name, OLD | DISPLACED))
                || (has_snapshot && super::database::snapshot::is_snapshot(name));
            if !expected {
                return Err(io::Error::other("unexpected file in the rollback folder"));
            }
        }
        Ok(())
    }

    /// Put `new` in the place of `site/`, which moves into the rollback folder.
    pub fn replace(&self, new: &Path, step: &SiteStep) -> io::Result<()> {
        step.original.verify(self.site)?;
        files::check_dir(&self.rollback())?;
        if let Some(dropped) = &step.dropped {
            files::check_dir(&self.runtime.join("imported"))?;
            files::check_private_file(&self.site.join(&dropped.name))?;
            let imported = self.imported(dropped);
            if let Some(folder) = imported.parent() {
                files::create_dir_all(folder)?;
            }
            rename(&self.site.join(&dropped.name), &imported)?;
        }
        rename(self.site, &self.rollback().join(OLD))?;
        rename(new, self.site)
    }

    /// Bring back what [`Self::replace`] moved, however far it came. The
    /// replaced code waits in the rollback folder for
    /// [`Self::set_aside_new`].
    pub fn restore(&self, step: &SiteStep, new: &OldCode) -> io::Result<()> {
        let old = self.rollback().join(OLD);
        if exists(&old)? {
            if exists(self.site)? {
                // There is one already if a crash came between these renames,
                // and somebody made another folder since.
                self.set_aside_new(step, new)?;
                let displaced = self.rollback().join(DISPLACED);
                remove_dir(&displaced)?;
                rename(self.site, &displaced)?;
            }
            rename(&old, self.site)?;
        }
        if let Some(dropped) = &step.dropped {
            let (imported, place) = (self.imported(dropped), self.site.join(&dropped.name));
            if exists(&imported)? && !exists(&place)? {
                rename(&imported, &place)?;
            }
        }
        Ok(())
    }

    /// Move the operator's files out of the old code, and name them.
    pub fn set_aside(&self, step: &SiteStep) -> io::Result<Option<SetAside>> {
        self.keep(&self.rollback().join(OLD), &step.old, &step.aside)
    }

    /// Like [`Self::set_aside`], for the code that [`Self::restore`] replaced.
    /// `new` says what it was before anybody changed it.
    pub fn set_aside_new(&self, step: &SiteStep, new: &OldCode) -> io::Result<Option<SetAside>> {
        self.keep(&self.rollback().join(DISPLACED), new, &step.aside)
    }

    /// Move whatever is not part of `origin` from `code` to `removed/<name>/`.
    /// This can be repeated: it goes on with the files that are left.
    fn keep(&self, code: &Path, origin: &OldCode, name: &str) -> io::Result<Option<SetAside>> {
        if !exists(code)? {
            return Ok(None);
        }
        let changed = changes(code, origin)?;
        if changed.as_ref().is_some_and(Vec::is_empty) {
            return Ok(None);
        }
        let removed = self.runtime.join("removed");
        private_folder(&removed)?;
        let name = vacant(&removed, name, changed.as_deref())?;
        let folder = format!("runtime/app/removed/{name}");
        // Before the first one is moved: after a crash, nothing else tells.
        log::warn!("Files that were added or changed by hand are moved to {folder}");
        let aside = removed.join(name);
        let Some(changed) = changed else {
            rename(code, &aside)?;
            let files = vec!["the whole folder".to_owned()];
            return Ok(Some(SetAside { folder, files }));
        };
        for path in &changed {
            let place = aside.join(path);
            if let Some(parent) = place.parent() {
                files::create_dir_all(parent)?;
            }
            rename(&code.join(path), &place)?;
        }
        let files = changed.iter().map(|path| path.display().to_string());
        Ok(Some(SetAside {
            folder,
            files: files.collect(),
        }))
    }
}

/// What in `code` is not part of `origin`. `None` if nothing tells, or if it is
/// a link or a file, which is never opened.
fn changes(code: &Path, origin: &OldCode) -> io::Result<Option<Vec<PathBuf>>> {
    if !fs::symlink_metadata(code)?.is_dir() {
        return Ok(None);
    }
    match origin {
        OldCode::Folder => Ok(None),
        OldCode::Placeholder => {
            let mut found = Vec::new();
            for entry in fs::read_dir(code)? {
                let entry = entry?;
                let is_package = entry.file_name().to_str().is_some_and(is_package);
                if is_package || is_content(&entry)? {
                    found.push(entry.file_name().into());
                }
            }
            Ok(Some(found))
        }
        OldCode::Package(digest) => {
            let found = edits(code, digest)?;
            Ok((!found.is_unknown).then_some(found.changed))
        }
    }
}

/// The first of `name`, `name-2` and so on in `removed` that can take `files`,
/// or a whole folder, without replacing anything. It stays the same one after an
/// interruption, because what was moved is not in the code any more.
fn vacant(removed: &Path, name: &str, files: Option<&[PathBuf]>) -> io::Result<String> {
    let mut parts = Path::new(name).components();
    if !matches!(
        (parts.next(), parts.next()),
        (Some(Component::Normal(_)), None)
    ) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "the journal names no folder for them",
        ));
    }
    let whole = [PathBuf::new()];
    let files = files.unwrap_or(&whole);
    let mut candidate = name.to_owned();
    let mut number = 1_u32;
    loop {
        let mut is_vacant = true;
        for file in files {
            is_vacant = is_vacant && is_free(removed, &Path::new(&candidate).join(file))?;
        }
        if is_vacant {
            return Ok(candidate);
        }
        number = number.saturating_add(1);
        candidate = format!("{name}-{number}");
    }
}

/// Whether nothing is at `path` below `root`, and only folders are on the way.
fn is_free(root: &Path, path: &Path) -> io::Result<bool> {
    let mut place = root.to_owned();
    let mut parts = path.components().peekable();
    while let Some(part) = parts.next() {
        place.push(part);
        match fs::symlink_metadata(&place) {
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(true),
            Err(error) => return Err(error),
            Ok(found) if files::is_link(&found) => {
                return Err(io::Error::other("a set-aside path is a link"));
            }
            Ok(found) if found.is_dir() && parts.peek().is_some() => {}
            Ok(_) => return Ok(false),
        }
    }
    Ok(false)
}

/// Whether anything is there. A link counts, wherever it points.
fn exists(path: &Path) -> io::Result<bool> {
    match fs::symlink_metadata(path) {
        Ok(_) => Ok(true),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(error),
    }
}

fn private_folder(path: &Path) -> io::Result<()> {
    if fs::symlink_metadata(path).is_ok_and(|found| !found.is_dir()) {
        return Err(io::Error::new(
            io::ErrorKind::NotADirectory,
            format!("{} is a link or a file, not a folder", path.display()),
        ));
    }
    files::create_dir_all(path)?;
    restrict_to_owner(path)
}

/// Create a folder with only the placeholder in it.
pub fn create_placeholder(folder: &Path) -> io::Result<()> {
    files::create_dir_all(folder)?;
    files::publish_new(&folder.join(INDEX), PLACEHOLDER_HTML.as_bytes())
}

/// Rename, and make it last.
fn rename(from: &Path, to: &Path) -> io::Result<()> {
    if exists(to)? {
        return Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            "a move would replace existing data",
        ));
    }
    move_entry(from, to)?;
    #[cfg(unix)]
    {
        files::sync_parent(from)?;
        files::sync_parent(to)?;
    }
    Ok(())
}

#[cfg(unix)]
fn move_entry(from: &Path, to: &Path) -> io::Result<()> {
    fs::rename(from, to)
}

/// Windows refuses this while a scanner or an ending request has a file open.
#[cfg(not(unix))]
fn move_entry(from: &Path, to: &Path) -> io::Result<()> {
    const PAUSE: std::time::Duration = std::time::Duration::from_millis(100);
    for _ in 0..30 {
        match fs::rename(from, to) {
            Err(error) if error.kind() == io::ErrorKind::PermissionDenied => {
                std::thread::sleep(PAUSE);
            }
            result => return result,
        }
    }
    fs::rename(from, to)
}
