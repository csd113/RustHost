//! Removing an application, and deleting what it left behind.
//!
//! These are two actions. Removing keeps everything below `app-data/`; deleting
//! is possible only for an application that is not installed. Whoever asks for
//! one has to be confirmed first: see [`crate::admin::access`].

use std::{
    fs, io,
    path::{Path, PathBuf},
    sync::Arc,
};

use rusthost_package::id::PackageId;

use super::{
    Mode,
    activate::Host,
    data::AppData,
    database, files as stored,
    switch::DRAIN,
    views::{KeptData, SetAside},
};
use crate::{
    plugins::{
        endpoint::random_name,
        failure::{CONFLICT, NOT_FOUND, Result, failed, refuse},
        install::blocking,
        plugin::lock,
        remove_dir,
    },
    storage::layout,
};

/// Start of the name of a folder whose deletion has begun. No ID has a dot.
const DELETED: &str = ".deleted-";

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

    /// Data of applications that are not installed. Blocking.
    pub fn kept_data(&self) -> Result<Vec<KeptData>> {
        let installed = match self.records.load()? {
            Some(record) => record.app.map(|app| app.id),
            None => None,
        };
        let all = self.app_data_root();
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
            if is_folder && Some(&id) != installed.as_ref() {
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
            // The cleanup of a completed change needs nothing of this data.
            host.settle()?;
            let record = host.records.load()?;
            if record
                .and_then(|record| record.app)
                .is_some_and(|app| app.id == id)
            {
                return Err(refuse(
                    CONFLICT,
                    format!("{id} is installed; remove the application first"),
                ));
            }
            // A waiting package was checked with this data.
            drop(lock(&host.shown).take_if(|shown| shown.plan.id == id));
            let folder = layout::app_data(host.data_dir(), id.as_str());
            let is_folder = fs::symlink_metadata(&folder).is_ok_and(|found| found.is_dir());
            if !is_folder {
                return Err(refuse(NOT_FOUND, format!("{id} has no data here")));
            }
            // First out of the way as a whole, so that no half is left.
            let name = random_name(6).map_err(failed("The deletion could not be named"))?;
            let deleted = host.app_data_root().join(format!("{DELETED}{name}"));
            fs::rename(&folder, &deleted).map_err(failed("The data could not be deleted"))?;
            log::info!("The data of {id} was deleted");
            host.finish_deletions()
        })
        .await
    }

    /// Delete folders whose deletion was interrupted. Blocking.
    pub(super) fn finish_deletions(&self) -> Result<()> {
        let entries = match fs::read_dir(self.app_data_root()) {
            Ok(entries) => entries,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
            Err(error) => return Err(failed("The folder app-data could not be read")(error)),
        };
        for entry in entries.flatten() {
            let name = entry.file_name();
            if name.to_str().is_some_and(|name| name.starts_with(DELETED)) {
                remove_dir(&entry.path()).map_err(failed("Deleted data is not gone completely"))?;
            }
        }
        Ok(())
    }
}

impl AppData {
    fn summary(&self, id: &PackageId) -> Result<KeptData> {
        let size = |path: &Path| fs::metadata(path).map_or(0, |found| found.len());
        let (files, file_bytes) = count(&self.folder.join(stored::FOLDER))
            .map_err(failed("The stored files could not be counted"))?;
        Ok(KeptData {
            id: id.clone(),
            version: self.last_version(),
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
