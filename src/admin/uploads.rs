//! Package files that the browser sent, until the manager has read them.

use std::{
    io::Write as _,
    path::{Path, PathBuf},
    sync::Mutex,
    time::{Duration, SystemTime},
};

use bytes::Bytes;
use http_body_util::BodyExt as _;
use hyper::body::Incoming;
use rusthost_package::plugin::EXTENSION;

use crate::{
    plugins::{
        endpoint::random_name,
        failure::{CONFLICT, NOT_FOUND, PACKAGE_INVALID, Result, failed, refuse},
        install::blocking,
        plugin::lock,
    },
    storage::{files, layout, private_dir::restrict_to_owner},
};

/// As long as a prepared installation waits for its confirmation.
const MAX_AGE: Duration = Duration::from_mins(10);
const MAX_KEPT: usize = 4;
const FRAME_TIMEOUT: Duration = Duration::from_secs(30);

pub struct Uploads {
    folder: PathBuf,
    max_bytes: u64,
    /// Names of complete files, oldest first.
    complete: Mutex<Vec<String>>,
    /// One at a time, so that a disk cannot be filled in parallel.
    receiving: tokio::sync::Mutex<()>,
}

/// Deleted when dropped, unless it was completed.
struct Unfinished(Option<PathBuf>);

impl Drop for Unfinished {
    fn drop(&mut self) {
        if let Some(path) = self.0.take()
            && files::remove(&path).is_err()
        {
            log::debug!("An unfinished upload is deleted later");
        }
    }
}

fn is_old(path: &Path) -> bool {
    let modified = path.metadata().and_then(|metadata| metadata.modified());
    modified
        .ok()
        .and_then(|modified| SystemTime::now().duration_since(modified).ok())
        .is_some_and(|age| age > MAX_AGE)
}

impl Uploads {
    pub fn new(data_dir: &Path, max_bytes: u64) -> Self {
        Self {
            folder: layout::admin(data_dir).join("uploads"),
            max_bytes,
            complete: Mutex::default(),
            receiving: tokio::sync::Mutex::default(),
        }
    }

    /// Delete what an earlier run left. Blocking.
    pub fn clear(&self) {
        lock(&self.complete).clear();
        match std::fs::remove_dir_all(&self.folder) {
            Err(error) if error.kind() != std::io::ErrorKind::NotFound => {
                log::warn!("Old uploads could not be deleted: {error}");
            }
            _ => {}
        }
    }

    /// Write the body to a private file. Returns the name it has from now on.
    ///
    /// # Errors
    /// Refuses more bytes than a package may have, and a body that stops.
    pub async fn receive(&self, mut body: Incoming) -> Result<String> {
        let too_large = || {
            refuse(
                PACKAGE_INVALID,
                "the file is larger than a plugin package may be ([packages] max_plugin_size)",
            )
        };
        if hyper::body::Body::size_hint(&body).lower() > self.max_bytes {
            return Err(too_large());
        }
        let _receiving = self
            .receiving
            .try_lock()
            .map_err(|_busy| refuse(CONFLICT, "another file is being received"))?;
        let id = random_name(8).map_err(failed("The file could not be received"))?;
        let path = self.folder.join(format!("{id}.{EXTENSION}"));
        self.make_room().await?;
        let (folder, target) = (self.folder.clone(), path.clone());
        let mut file = blocking(move || {
            files::create_dir_all(&folder)
                .and_then(|()| restrict_to_owner(&folder))
                .and_then(|()| files::create_new_private(&target))
                .map_err(failed("The file could not be saved"))
        })
        .await?;
        let mut unfinished = Unfinished(Some(path));
        let mut left = self.max_bytes;
        loop {
            let frame = tokio::time::timeout(FRAME_TIMEOUT, body.frame())
                .await
                .map_err(|_elapsed| refuse(PACKAGE_INVALID, "the browser stopped sending"))?;
            let Some(frame) = frame else {
                break;
            };
            let frame = frame.map_err(failed("The file did not arrive"))?;
            let Ok(bytes) = frame.into_data() else {
                continue;
            };
            left = left
                .checked_sub(u64::try_from(bytes.len()).unwrap_or(u64::MAX))
                .ok_or_else(too_large)?;
            file = append(file, bytes).await?;
        }
        blocking(move || {
            file.sync_all()
                .map_err(failed("The file could not be saved"))
        })
        .await?;
        unfinished.0 = None;
        lock(&self.complete).push(id.clone());
        Ok(id)
    }

    /// The file of an upload that is still there.
    ///
    /// # Errors
    /// Fails for a name that was not given out, or that is too old.
    pub fn find(&self, id: &str) -> Result<PathBuf> {
        let path = self.path(id);
        if lock(&self.complete).iter().any(|known| known == id) && !is_old(&path) {
            return Ok(path);
        }
        Err(refuse(
            NOT_FOUND,
            "the uploaded file is not there any more; choose it again",
        ))
    }

    fn path(&self, id: &str) -> PathBuf {
        self.folder.join(format!("{id}.{EXTENSION}"))
    }

    /// Forget old files, and the oldest if there are too many. A file that is
    /// still open on Windows is deleted the next time `RustHost` starts.
    async fn make_room(&self) -> Result<()> {
        let known = lock(&self.complete).clone();
        let extra = known.len().saturating_sub(MAX_KEPT.saturating_sub(1));
        let paths: Vec<PathBuf> = known.iter().map(|id| self.path(id)).collect();
        let kept = blocking(move || {
            let mut kept = Vec::new();
            for (index, (id, path)) in known.into_iter().zip(paths).enumerate() {
                if index >= extra && !is_old(&path) {
                    kept.push(id);
                } else if files::remove(&path).is_err() {
                    log::debug!("An old upload is deleted later");
                }
            }
            Ok(kept)
        })
        .await?;
        *lock(&self.complete) = kept;
        Ok(())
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
