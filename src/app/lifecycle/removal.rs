//! Removing an application, and deleting what it left behind.
//!
//! These are two actions. Removing keeps everything below `app-data/`; deleting
//! is possible only for an application that is not installed. Whoever asks for
//! one has to be confirmed first: see [`crate::admin::access`].

use std::{
    fs, io,
    io::Write as _,
    path::{Path, PathBuf},
    sync::Arc,
};

use rusthost_package::id::PackageId;

use super::{activate::Host, switch::DRAIN};
use crate::app::{
    Mode,
    data::AppData,
    database, files as stored,
    record::{Deletion, is_hex},
    views::{KeptData, SetAside},
};
use crate::{
    platform::storage::{files, layout},
    plugins::{
        endpoint::random_name,
        failure::{CONFLICT, NOT_FOUND, Result, failed, refuse},
        installation::install::blocking,
        plugin::lock,
        remove_dir,
    },
};

/// Start of the name of a folder whose deletion has begun. No ID has a dot.
const DELETED: &str = ".deleted-";
const MARKER: &str = ".rusthost-deletion";
const INCOMPLETE: &str = "The pending application data deletion could not be verified";

impl Deletion {
    fn binding(&self) -> String {
        format!("id = \"{}\"\ntoken = \"{}\"\n", self.id, self.token)
    }

    fn mark(&self, original: &Path) -> io::Result<()> {
        let marker = original.join(MARKER);
        let mut file = files::create_new_private(&marker)?;
        file.write_all(self.binding().as_bytes())?;
        file.sync_all()?;
        #[cfg(unix)]
        files::sync_parent(&marker)?;
        Ok(())
    }

    /// Keep the binding until every other entry is gone. Recovery can resume
    /// after any individual removal without trusting a directory name.
    fn empty(retired: &Path) -> io::Result<()> {
        for entry in fs::read_dir(retired)? {
            let entry = entry?;
            if entry.file_name() == MARKER {
                continue;
            }
            let metadata = fs::symlink_metadata(entry.path())?;
            if metadata.is_dir() && !files::is_link(&metadata) {
                remove_dir(&entry.path())?;
            } else {
                fs::remove_file(entry.path())?;
            }
        }
        #[cfg(unix)]
        files::sync_parent(&retired.join(MARKER))?;
        Ok(())
    }
}

impl Host {
    /// Stop the application, take its code out of the site and put the
    /// placeholder there. Its data stays.
    pub async fn remove(self: &Arc<Self>, id: &PackageId) -> Result<Option<SetAside>> {
        let _changes = self.changes.lock().await;
        let app = self.deployment()?.app.filter(|app| app.id == *id);
        let Some(app) = app else {
            return Err(refuse(NOT_FOUND, format!("{id} is not installed")));
        };
        // Before anything is stopped.
        let host = Arc::clone(self);
        blocking(move || host.recover()).await?;
        self.close(DRAIN).await;
        let host = Arc::clone(self);
        let removed = blocking(move || host.remove_code(&app)).await;
        let aside = match removed {
            Ok(aside) => aside,
            // It is removed, and only the cleanup is left. The site stays closed
            // until that has worked.
            Err(error) if matches!(self.records.load(), Ok(None)) => {
                *lock(&self.shown) = None;
                self.fail(&error, None);
                return Err(error);
            }
            Err(error) => return Err(self.resume_previous(error).await),
        };
        *lock(&self.shown) = None;
        *lock(&self.problem) = None;
        if self.records.is_static() {
            self.gate.send_replace(Mode::Static);
        }
        log::info!("{id} was removed; its data was kept");
        Ok(aside)
    }

    /// Settings may be entered before the first approval. Do not treat
    /// data in use by that review as abandoned. Discard it explicitly first.
    fn reviewing(&self) -> Option<PackageId> {
        self.discard_old();
        lock(&self.shown)
            .as_ref()
            .map(|shown| shown.plan.id.clone())
    }

    /// Data of applications that are not installed or under review. Blocking.
    pub fn kept_data(&self) -> Result<Vec<KeptData>> {
        let installed = match self.current_record()? {
            Some(record) => record.app.map(|app| app.id),
            None => None,
        };
        let reviewing = self.reviewing();
        let all = self.app_data_root();
        files::check_dir(&all).map_err(failed("Unsafe application data folder"))?;
        let entries = match fs::read_dir(&all) {
            Ok(entries) => entries,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(error) => return Err(failed("The folder app-data could not be read")(error)),
        };
        let mut found = Vec::new();
        for entry in entries.flatten() {
            let id = entry
                .file_name()
                .to_str()
                .and_then(|name| name.parse().ok());
            let Some(id) = id else { continue };
            let is_folder = entry.file_type().is_ok_and(|kind| kind.is_dir());
            if is_folder && Some(&id) != installed.as_ref() && Some(&id) != reviewing.as_ref() {
                found.push(self.data(&id).summary(&id)?);
            }
        }
        found.sort_by(|left, right| left.id.cmp(&right.id));
        Ok(found)
    }

    fn app_data_root(&self) -> PathBuf {
        self.data_dir().join("app-data")
    }

    /// Delete everything an application left behind. Nothing can bring it back.
    pub async fn delete_data(self: &Arc<Self>, id: &PackageId) -> Result<()> {
        let _changes = self.changes.lock().await;
        let (host, id) = (Arc::clone(self), id.clone());
        blocking(move || {
            host.recover()?;
            host.finish_deletions()?;
            let record = host.current_record()?;
            if record
                .and_then(|record| record.app)
                .is_some_and(|app| app.id == id)
            {
                return Err(refuse(
                    CONFLICT,
                    format!("{id} is installed; remove the application first"),
                ));
            }
            if host.reviewing().as_ref() == Some(&id) {
                return Err(refuse(
                    CONFLICT,
                    format!("{id} is under review; cancel the review before deleting its data"),
                ));
            }
            let folder = layout::app_data(host.data_dir(), id.as_str());
            files::check_dir(&host.app_data_root()).map_err(failed(INCOMPLETE))?;
            if !files::check_dir(&folder).map_err(failed(INCOMPLETE))? {
                return Err(refuse(NOT_FOUND, format!("{id} has no data here")));
            }
            let deletion = Deletion {
                id,
                target: files::DirectoryId::read(&folder).map_err(failed(INCOMPLETE))?,
                token: random_name(16).map_err(failed("The deletion could not be named"))?,
                cleared: false,
            };
            let retired = host
                .app_data_root()
                .join(format!("{DELETED}{}", deletion.token));
            if files::check_dir(&retired).map_err(failed(INCOMPLETE))?
                || folder
                    .join(MARKER)
                    .try_exists()
                    .map_err(failed(INCOMPLETE))?
            {
                return Err(refuse(CONFLICT, INCOMPLETE));
            }
            host.records.save_deletion(&deletion)?;
            deletion.mark(&folder).map_err(failed(INCOMPLETE))?;
            host.finish_deletions()
        })
        .await
    }

    /// Only the recorded operation may resume. Never enumerate private
    /// directories by prefix, or adopt a restored copy at the original path.
    pub(super) fn finish_deletions(&self) -> Result<()> {
        let Some(mut deletion) = self.records.deletion()? else {
            return Ok(());
        };
        let conflict = || refuse(CONFLICT, INCOMPLETE);
        if !is_hex(&deletion.token, 32)
            || self.records.journal()?.is_some()
            || self
                .current_record()?
                .and_then(|record| record.app)
                .is_some_and(|app| app.id == deletion.id)
        {
            return Err(conflict());
        }
        let root = self.app_data_root();
        let original = root.join(deletion.id.as_str());
        let retired = root.join(format!("{DELETED}{}", deletion.token));
        files::check_dir(&root).map_err(failed(INCOMPLETE))?;
        let live = files::check_dir(&original).map_err(failed(INCOMPLETE))?;
        let moved = files::check_dir(&retired).map_err(failed(INCOMPLETE))?;
        if live && moved {
            return Err(conflict());
        }
        if !moved && (!live || deletion.cleared) {
            return self.records.clear_deletion();
        }
        let target = if moved { &retired } else { &original };
        deletion.target.verify(target).map_err(failed(INCOMPLETE))?;
        let marker = target.join(MARKER);
        let bound = match files::read_bounded(&marker, 512) {
            Ok(bytes) if bytes == deletion.binding().as_bytes() => true,
            Err(error) if error.kind() == io::ErrorKind::NotFound => false,
            _ => return Err(conflict()),
        };
        if !bound && !moved {
            // Interrupted before the directory was marked. Cancel without
            // touching whatever is at the original path now.
            return self.records.clear_deletion();
        }
        if !deletion.cleared {
            if !bound {
                return Err(conflict());
            }
            if !moved {
                fs::rename(&original, &retired).map_err(failed(INCOMPLETE))?;
                #[cfg(unix)]
                files::sync_parent(&retired).map_err(failed(INCOMPLETE))?;
            }
            deletion
                .target
                .verify(&retired)
                .map_err(failed(INCOMPLETE))?;
            Deletion::empty(&retired).map_err(failed(INCOMPLETE))?;
            deletion.cleared = true;
            self.records.save_deletion(&deletion)?;
        }
        // After this point a restored, nonempty directory can never be
        // recursively removed, even if cleanup of the receipt was interrupted.
        if bound {
            files::remove(&retired.join(MARKER)).map_err(failed(INCOMPLETE))?;
        }
        fs::remove_dir(&retired).map_err(failed(INCOMPLETE))?;
        #[cfg(unix)]
        files::sync_parent(&retired).map_err(failed(INCOMPLETE))?;
        self.records.clear_deletion()?;
        log::info!("The data of {} was deleted", deletion.id);
        Ok(())
    }
}

impl AppData {
    fn summary(&self, id: &PackageId) -> Result<KeptData> {
        let version = self.last_version()?;
        let size = |path: &Path| fs::metadata(path).map_or(0, |found| found.len());
        let (files, file_bytes) = count(&self.folder.join(stored::FOLDER))
            .map_err(failed("The stored files could not be counted"))?;
        Ok(KeptData {
            id: id.clone(),
            version,
            database: size(&database::file(&self.folder)),
            files,
            file_bytes,
            has_settings: self.has_settings(),
            has_secrets: self.has_secrets(),
        })
    }
}

/// The number and size of all files. Links are not followed.
fn count(folder: &Path) -> io::Result<(usize, u64)> {
    let (mut files, mut bytes) = (0_usize, 0_u64);
    let mut waiting = vec![folder.to_owned()];
    while let Some(folder) = waiting.pop() {
        let entries = match fs::read_dir(&folder) {
            Err(error) if error.kind() == io::ErrorKind::NotFound => continue,
            entries => entries?,
        };
        for entry in entries {
            let entry = entry?;
            let found = entry.metadata()?;
            if found.is_dir() {
                waiting.push(entry.path());
            } else {
                files = files.saturating_add(1);
                bytes = bytes.saturating_add(found.len());
            }
        }
    }
    Ok((files, bytes))
}
