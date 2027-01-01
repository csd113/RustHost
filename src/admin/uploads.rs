//! Package files that the browser sent, until the manager has read them, and
//! those that were built here, until the browser has them.

use std::{
    io::{Read as _, Seek as _, SeekFrom, Write as _},
    path::{Path, PathBuf},
    sync::Mutex,
    time::{Duration, SystemTime},
};

use tokio::time::Instant;

use bytes::Bytes;
use http_body_util::BodyExt as _;
use hyper::body::Incoming;

use crate::{
    platform::storage::{files, layout, private_dir::restrict_to_owner},
    plugins::{
        endpoint::random_name,
        failure::{CONFLICT, CallError, NOT_FOUND, PACKAGE_INVALID, Result, failed, refuse},
        installation::install::blocking,
        plugin::lock,
    },
};

/// As long as a prepared installation waits for its confirmation.
const MAX_AGE: Duration = Duration::from_mins(10);
pub(super) const MAX_KEPT: usize = 4;
const FRAME_TIMEOUT: Duration = Duration::from_secs(30);
/// The browser asks for a built file in parts, so that no answer is large.
pub const PART_BYTES: u64 = 4 * 1024 * 1024;
/// How often old files are looked for.
const CLEANING: Duration = Duration::from_secs(30);
/// An installation can be prepared again with another choice.
const MAX_PLANS: usize = 4;

pub struct Uploads {
    folder: PathBuf,
    /// Every file that may be there, oldest first.
    known: Mutex<Vec<Upload>>,
    /// One at a time, so that a disk cannot be filled in parallel.
    receiving: tokio::sync::Mutex<()>,
}

struct Upload {
    id: String,
    /// Both, because a computer can sleep and its clock can be set.
    since: (Instant, SystemTime),
    /// How many receive or read it now.
    users: usize,
    /// Prepared installations that came from it.
    plans: Vec<String>,
    /// Nobody can ask for it any more. It stays here until it is deleted.
    is_unwanted: bool,
}

impl Upload {
    fn is_old(&self) -> bool {
        let (since, clock) = self.since;
        let by_clock = SystemTime::now().duration_since(clock).unwrap_or_default();
        since.elapsed().max(by_clock) > MAX_AGE
    }
}

/// Keeps the file as long as somebody works with it.
pub struct InUse<'a> {
    uploads: &'a Uploads,
    id: String,
}

impl InUse<'_> {
    pub fn path(&self) -> PathBuf {
        self.uploads.path(&self.id)
    }

    /// Keep it for `plan`, so that another choice can be made.
    pub fn keep_for(&self, plan: &str) {
        self.uploads.change(&self.id, |upload| {
            if upload.plans.len() >= MAX_PLANS {
                upload.plans.remove(0);
            }
            upload.plans.push(plan.to_owned());
        });
    }

    /// This operation will not read the original again. Preserve it if
    /// another reader or review still needs it.
    pub async fn release(self) {
        let uploads = self.uploads;
        uploads.change(&self.id, |upload| {
            upload.is_unwanted |= upload.users == 1 && upload.plans.is_empty();
        });
        drop(self);
        uploads.clean().await;
    }

    /// All of it has arrived. Its age counts from now.
    fn complete(&self) {
        self.uploads.change(&self.id, |upload| {
            upload.since = (Instant::now(), SystemTime::now());
            upload.is_unwanted = false;
        });
    }
}

impl Drop for InUse<'_> {
    fn drop(&mut self) {
        self.uploads.change(&self.id, |upload| {
            upload.users = upload.users.saturating_sub(1);
        });
    }
}

fn prepare_folder(folder: &Path) -> std::io::Result<()> {
    files::check_dirs(folder, 3)?;
    files::create_dir_all(folder)?;
    restrict_to_owner(folder)
}

impl Uploads {
    pub fn new(data_dir: &Path) -> Self {
        Self {
            folder: layout::admin(data_dir).join("uploads"),
            known: Mutex::default(),
            receiving: tokio::sync::Mutex::default(),
        }
    }

    fn change(&self, id: &str, change: impl FnOnce(&mut Upload)) {
        if let Some(upload) = lock(&self.known).iter_mut().find(|known| known.id == id) {
            change(upload);
        }
    }

    /// Delete what an earlier run left. Blocking.
    pub fn clear(&self) {
        lock(&self.known).clear();
        match files::check_dirs(&self.folder, 3)
            .and_then(|()| std::fs::remove_dir_all(&self.folder))
        {
            Err(error) if error.kind() != std::io::ErrorKind::NotFound => {
                log::warn!("Old uploads could not be deleted: {error}");
            }
            _ => {}
        }
    }

    /// Write the body to a private file. Returns the name it has from now on.
    ///
    /// # Errors
    /// Refuses more bytes than the limit, and a body that stops.
    pub async fn receive(&self, body: Incoming, limit: Limit) -> Result<String> {
        if hyper::body::Body::size_hint(&body).lower() > limit.max_bytes {
            return Err(limit.exceeded());
        }
        let _receiving = self.receiving.try_lock().map_err(|_busy| {
            refuse(CONFLICT, "another upload is in progress. Try again shortly")
        })?;
        self.make_room().await?;
        let receipt = self.expect()?;
        let received = self.write(body, &receipt.path(), limit).await;
        if received.is_ok() {
            receipt.complete();
        }
        let id = receipt.id.clone();
        drop(receipt);
        if received.is_err() {
            self.clean().await;
        }
        received.map(|()| id)
    }

    /// Keep a file that `build` puts into an empty folder. Returns its name from
    /// now on, and what else `build` returns.
    ///
    /// # Errors
    /// Fails if `build` does.
    pub async fn keep<T: Send + 'static>(
        &self,
        build: impl FnOnce(&Path) -> Result<(PathBuf, T)> + Send + 'static,
    ) -> Result<(String, T)> {
        let _receiving = self.receiving.try_lock().map_err(|_busy| {
            refuse(
                CONFLICT,
                "another upload or build is in progress. Try again shortly",
            )
        })?;
        self.make_room().await?;
        let receipt = self.expect()?;
        let (folder, target) = (self.folder.clone(), receipt.path());
        let made = blocking(move || {
            let work = target.with_extension("folder");
            prepare_folder(&folder)
                .and_then(|()| std::fs::create_dir(&work))
                .map_err(failed("The file could not be saved"))?;
            let made = build(&work).and_then(|(file, rest)| {
                std::fs::rename(file, &target).map_err(failed("The file could not be saved"))?;
                Ok(rest)
            });
            if let Err(error) = std::fs::remove_dir_all(&work) {
                log::warn!("A folder for a new package could not be deleted: {error}");
            }
            made
        })
        .await;
        if made.is_ok() {
            receipt.complete();
        }
        let id = receipt.id.clone();
        drop(receipt);
        if made.is_err() {
            self.clean().await;
        }
        made.map(|rest| (id, rest))
    }

    /// One part of a file, empty after its end.
    ///
    /// # Errors
    /// Fails if the file is not there any more.
    pub async fn part(&self, id: &str, number: u64) -> Result<Vec<u8>> {
        let file = self.open(id)?;
        let path = file.path();
        blocking(move || {
            let read = || {
                let mut file = std::fs::File::open(path)?;
                file.seek(SeekFrom::Start(number.saturating_mul(PART_BYTES)))?;
                let mut part = Vec::new();
                file.take(PART_BYTES).read_to_end(&mut part)?;
                Ok(part)
            };
            read().map_err(failed::<std::io::Error>("The file could not be read"))
        })
        .await
    }

    /// A new name. Unless its file is completed, it is deleted with the next
    /// cleaning.
    fn expect(&self) -> Result<InUse<'_>> {
        let id = random_name(8).map_err(failed("The file could not be received"))?;
        lock(&self.known).push(Upload {
            id: id.clone(),
            since: (Instant::now(), SystemTime::now()),
            users: 1,
            plans: Vec::new(),
            is_unwanted: true,
        });
        Ok(InUse { uploads: self, id })
    }

    async fn write(&self, mut body: Incoming, path: &Path, limit: Limit) -> Result<()> {
        let (folder, target) = (self.folder.clone(), path.to_owned());
        let mut file = blocking(move || {
            prepare_folder(&folder)
                .and_then(|()| files::create_new_private(&target))
                .map_err(failed("The file could not be saved"))
        })
        .await?;
        let mut left = limit.max_bytes;
        loop {
            let frame = tokio::time::timeout(FRAME_TIMEOUT, body.frame())
                .await
                .map_err(|_elapsed| refuse(PACKAGE_INVALID, "the upload timed out"))?;
            let Some(frame) = frame else {
                break;
            };
            let frame = frame.map_err(failed("Upload interrupted"))?;
            let Ok(bytes) = frame.into_data() else {
                continue;
            };
            left = left
                .checked_sub(u64::try_from(bytes.len()).unwrap_or(u64::MAX))
                .ok_or_else(|| limit.exceeded())?;
            file = append(file, bytes).await?;
        }
        blocking(move || {
            file.sync_all()
                .map_err(failed("The file could not be saved"))
        })
        .await
    }

    /// The file of an upload that is still there. It stays while the answer is
    /// kept.
    ///
    /// # Errors
    /// Fails for a name that was not given out, or that is too old.
    pub fn open(&self, id: &str) -> Result<InUse<'_>> {
        let is_there = lock(&self.known)
            .iter_mut()
            .find(|known| known.id == id && !known.is_unwanted && !known.is_old())
            .map(|upload| upload.users = upload.users.saturating_add(1))
            .is_some();
        if is_there {
            return Ok(InUse {
                uploads: self,
                id: id.to_owned(),
            });
        }
        Err(refuse(
            NOT_FOUND,
            "the upload is no longer available. Choose the file again",
        ))
    }

    /// `plan` was thrown away. Delete its file, unless another plan still
    /// belongs to it.
    pub async fn forget_plan(&self, plan: &str) {
        self.end_plan(plan, |upload| upload.plans.retain(|known| known != plan))
            .await;
    }

    /// `plan` was installed. Its file has done its work, whatever else was
    /// prepared from it.
    pub async fn forget_installed(&self, plan: &str) {
        self.end_plan(plan, |upload| upload.plans.clear()).await;
    }

    async fn end_plan(&self, plan: &str, end: impl Fn(&mut Upload)) {
        for upload in lock(&self.known).iter_mut() {
            if upload.plans.iter().any(|known| known == plan) {
                end(upload);
                upload.is_unwanted |= upload.plans.is_empty() && upload.users == 0;
            }
        }
        self.clean().await;
    }

    /// Delete old files for as long as the page runs.
    pub async fn keep_clean(&self) {
        loop {
            tokio::time::sleep(CLEANING).await;
            self.clean().await;
        }
    }

    fn path(&self, id: &str) -> PathBuf {
        self.folder.join(format!("{id}.package"))
    }

    /// Delete the files that nobody wants or that are too old. One that cannot
    /// be deleted now, such as an open one on Windows, is tried again the next
    /// time.
    async fn clean(&self) {
        let mut unwanted = Vec::new();
        for upload in lock(&self.known).iter_mut() {
            if upload.users == 0 && (upload.is_unwanted || upload.is_old()) {
                upload.is_unwanted = true;
                unwanted.push((upload.id.clone(), self.path(&upload.id)));
            }
        }
        if unwanted.is_empty() {
            return;
        }
        let folder = self.folder.clone();
        let deleted = blocking(move || {
            files::check_dirs(&folder, 3).map_err(failed("Unsafe upload directory"))?;
            unwanted.retain(|(_, path)| {
                let removed = files::remove(path);
                if let Err(error) = &removed {
                    log::debug!("An old upload is deleted later: {}", error.kind());
                }
                removed.is_ok()
            });
            Ok(unwanted)
        });
        if let Ok(deleted) = deleted.await {
            lock(&self.known).retain(|known| !deleted.iter().any(|(id, _)| *id == known.id));
        }
    }

    /// Delete the oldest file if there are too many, but none that is read.
    async fn make_room(&self) -> Result<()> {
        self.clean().await;
        let mut extra = lock(&self.known)
            .len()
            .saturating_sub(MAX_KEPT.saturating_sub(1));
        if extra == 0 {
            return Ok(());
        }
        // Those that wait for a decision last.
        for has_plan in [false, true] {
            for upload in lock(&self.known).iter_mut() {
                let is_free = upload.users == 0 && !upload.is_unwanted;
                if extra > 0 && is_free && upload.plans.is_empty() != has_plan {
                    upload.is_unwanted = true;
                    extra = extra.saturating_sub(1);
                }
            }
        }
        self.clean().await;
        if lock(&self.known).len() < MAX_KEPT {
            return Ok(());
        }
        Err(refuse(
            CONFLICT,
            "earlier uploads are still in use. Try again shortly",
        ))
    }
}

/// How large a file may be, and which setting says so.
#[derive(Clone, Copy)]
pub struct Limit {
    pub max_bytes: u64,
    pub setting: &'static str,
}

impl Limit {
    fn exceeded(self) -> CallError {
        refuse(
            PACKAGE_INVALID,
            format!(
                "the file exceeds the size limit set by [packages] {}",
                self.setting
            ),
        )
    }
}

async fn append(mut file: std::fs::File, bytes: Bytes) -> Result<std::fs::File> {
    blocking(move || {
        file.write_all(&bytes)
            .map_err(failed("The file could not be saved"))?;
        Ok(file)
    })
    .await
}

#[cfg(test)]
#[path = "../tests/unit/admin/uploads.rs"]
mod tests;
