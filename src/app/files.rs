//! Private files of an application.
//!
//! A new file is written to `files/incoming/`. A committed row in
//! `_rusthost_files` is what keeps it; only then it moves to `files/`. So a
//! crash at any moment leaves either a row whose file is found in one of the
//! two folders, or a leftover in `incoming/`, which the next start deletes.
//! Files outside `incoming/` are never deleted without being asked for.

use std::{
    fs, io,
    path::{Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
};

use rusqlite::OptionalExtension as _;
use rusthost_package::units::format_size;
use tokio::{io::AsyncWriteExt as _, task::spawn_blocking};
use tokio_util::sync::CancellationToken;

use super::database::{Database, Link};
use crate::{
    plugins::{
        endpoint::random_name,
        failure::{NOT_FOUND, Result, code, failed, refuse},
    },
    storage::{files, private_dir::restrict_to_owner},
};

pub const FOLDER: &str = "files";
const INCOMING: &str = "incoming";
pub const UNKNOWN_MEDIA: &str = "application/octet-stream";
const MAX_MEDIA_BYTES: usize = 100;

pub struct FileStore {
    folder: PathBuf,
    max_bytes: u64,
    /// Everything stored, with files that are still being written.
    used: AtomicU64,
}

/// A stored file as recorded.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Stored {
    pub id: String,
    pub size: u64,
    pub media: String,
}

/// A file that is deleted when this is dropped, unless it was kept.
pub struct NewFile {
    store: Arc<FileStore>,
    pub id: String,
    pub media: String,
    size: u64,
    is_kept: AtomicBool,
}

/// Receives the content of a new file.
pub struct Writer {
    file: tokio::fs::File,
    new: NewFile,
}

impl FileStore {
    /// Prepare the folder and finish what a crash interrupted. Blocking.
    pub fn open(data: &Path, link: &Link, max_bytes: u64) -> Result<Arc<Self>> {
        let folder = data.join(FOLDER);
        let store = Self {
            max_bytes,
            used: AtomicU64::new(0),
            folder,
        };
        let recover = || -> io::Result<()> {
            for folder in [store.folder.clone(), store.folder.join(INCOMING)] {
                files::create_dir_all(&folder)?;
                restrict_to_owner(&folder)?;
            }
            store.forget_deleted(link)?;
            for entry in fs::read_dir(store.folder.join(INCOMING))? {
                let entry = entry?;
                let name = entry.file_name();
                let is_stored = match name.to_str() {
                    Some(id) => find(link, id).map_err(io::Error::other)?.is_some(),
                    None => false,
                };
                if is_stored {
                    fs::rename(entry.path(), store.folder.join(name))?;
                } else if entry.file_type()?.is_file() {
                    fs::remove_file(entry.path())?;
                }
            }
            #[cfg(unix)]
            files::sync_parent(&store.folder.join(INCOMING))?;
            Ok(())
        };
        recover().map_err(failed("The stored files could not be prepared"))?;
        let used: i64 = link
            .connection
            .query_row(
                "SELECT coalesce(sum(size), 0) FROM _rusthost_files",
                (),
                |row| row.get(0),
            )
            .map_err(failed("The stored files could not be counted"))?;
        store
            .used
            .store(u64::try_from(used).unwrap_or(0), Ordering::SeqCst);
        Ok(Arc::new(store))
    }

    /// Finish deletions that were recorded.
    fn forget_deleted(&self, link: &Link) -> io::Result<()> {
        let list = || -> rusqlite::Result<Vec<String>> {
            link.connection
                .prepare("SELECT id FROM _rusthost_files WHERE deleted = 1")?
                .query_map((), |row| row.get(0))?
                .collect()
        };
        for id in list().map_err(io::Error::other)? {
            self.erase(link, &id)?;
        }
        Ok(())
    }

    /// Delete the content first: a row without a file can be finished later, a
    /// file without a row would stay for ever.
    fn erase(&self, link: &Link, id: &str) -> io::Result<()> {
        for path in self.places(id) {
            files::remove(&path)?;
        }
        link.connection
            .execute("DELETE FROM _rusthost_files WHERE id = ?1", [id])
            .map(drop)
            .map_err(io::Error::other)
    }

    fn places(&self, id: &str) -> [PathBuf; 2] {
        [self.folder.join(id), self.folder.join(INCOMING).join(id)]
    }

    fn reserve(&self, bytes: u64) -> Result<()> {
        let reserved = self
            .used
            .try_update(Ordering::SeqCst, Ordering::SeqCst, |used| {
                used.checked_add(bytes)
                    .filter(|total| *total <= self.max_bytes)
            });
        reserved.map(drop).map_err(|_used| {
            refuse(
                code::LIMIT_EXCEEDED,
                format!(
                    "max_file_storage = {} is reached; the limit is in the application's settings",
                    format_size(self.max_bytes)
                ),
            )
        })
    }

    fn release(&self, bytes: u64) {
        // It was reserved before, so this always succeeds.
        let _ = self
            .used
            .try_update(Ordering::SeqCst, Ordering::SeqCst, |used| {
                Some(used.saturating_sub(bytes))
            });
    }

    fn new_file(self: &Arc<Self>, media: &str) -> Result<NewFile> {
        let name = random_name(16).map_err(failed("A file could not be named"))?;
        Ok(NewFile {
            store: Arc::clone(self),
            id: format!("f_{name}"),
            media: clean_media(media),
            size: 0,
            is_kept: AtomicBool::new(false),
        })
    }

    pub async fn create(self: &Arc<Self>, media: &str) -> Result<Writer> {
        let new = self.new_file(media)?;
        let path = new.incoming();
        let file = spawn_blocking(move || files::create_new_private(&path))
            .await
            .map_err(failed("A file could not be created"))?
            .map_err(failed("A file could not be created"))?;
        Ok(Writer {
            file: tokio::fs::File::from_std(file),
            new,
        })
    }

    /// Take over a finished file, such as the output of a job. Blocking.
    pub fn adopt(self: &Arc<Self>, path: &Path, media: &str) -> Result<NewFile> {
        let not_taken = "An output file could not be stored";
        let size = fs::symlink_metadata(path).map_err(failed(not_taken))?.len();
        self.reserve(size)?;
        let mut new = match self.new_file(media) {
            Ok(new) => new,
            Err(error) => {
                self.release(size);
                return Err(error);
            }
        };
        new.size = size;
        let target = new.incoming();
        // Its process may still have it open. A copy cannot change any more.
        files::copy_private(path, &target).map_err(failed(not_taken))?;
        #[cfg(unix)]
        make_read_only(&target).map_err(failed(not_taken))?;
        Ok(new)
    }

    /// The path of a stored file, for reading.
    pub fn locate(&self, id: &str) -> io::Result<PathBuf> {
        let [stored, incoming] = self.places(id);
        // It may move from one place to the other between two looks.
        for path in [&stored, &incoming, &stored] {
            if path.try_exists()? {
                return Ok(path.clone());
            }
        }
        Err(io::ErrorKind::NotFound.into())
    }

    pub async fn stored(
        &self,
        database: &Database,
        cancel: &CancellationToken,
        id: &str,
    ) -> Result<Stored> {
        let id = id.to_owned();
        database
            .read(cancel, move |link| {
                find(link, &id)
                    .map_err(|error| link.explain(&error))?
                    .ok_or_else(|| no_file(&id))
            })
            .await
    }

    pub async fn delete(
        self: &Arc<Self>,
        database: &Database,
        cancel: &CancellationToken,
        id: &str,
    ) -> Result<()> {
        let (store, id) = (Arc::clone(self), id.to_owned());
        database
            .write(cancel, move |link| {
                let found = find(link, &id)
                    .map_err(|error| link.explain(&error))?
                    .ok_or_else(|| no_file(&id))?;
                link.connection
                    .execute(
                        "UPDATE _rusthost_files SET deleted = 1 WHERE id = ?1",
                        [&id],
                    )
                    .map_err(|error| link.explain(&error))?;
                store.release(found.size);
                // It is gone for the application. The rest is finished at the
                // next start if it fails now.
                if let Err(error) = store.erase(link, &id) {
                    log::warn!("A stored file could not be deleted yet: {error}");
                }
                Ok(())
            })
            .await
    }
}

pub fn no_file(id: &str) -> crate::plugins::failure::CallError {
    let shown: String = id.chars().take(40).collect();
    refuse(NOT_FOUND, format!("there is no file {shown}"))
}

fn find(link: &Link, id: &str) -> rusqlite::Result<Option<Stored>> {
    // It becomes the name of a file, so nothing else may ever pass.
    let is_id = id
        .strip_prefix("f_")
        .is_some_and(|name| name.bytes().all(|byte| byte.is_ascii_alphanumeric()));
    if !is_id {
        return Ok(None);
    }
    link.connection
        .query_row(
            "SELECT id, size, media FROM _rusthost_files WHERE id = ?1 AND deleted = 0",
            [id],
            |row| {
                Ok(Stored {
                    id: row.get(0)?,
                    size: u64::try_from(row.get::<_, i64>(1)?).unwrap_or(0),
                    media: row.get(2)?,
                })
            },
        )
        .optional()
}

impl NewFile {
    pub const fn size(&self) -> u64 {
        self.size
    }

    fn incoming(&self) -> PathBuf {
        self.store.folder.join(INCOMING).join(&self.id)
    }

    pub fn is_kept(&self) -> bool {
        self.is_kept.load(Ordering::SeqCst)
    }

    /// Flush the content, before a row refers to it.
    pub async fn flush(self: &Arc<Self>) -> Result<()> {
        let path = self.incoming();
        // Windows flushes only what is open for writing. There it is not read-only.
        let mut options = fs::OpenOptions::new();
        options.read(true).write(cfg!(windows));
        spawn_blocking(move || options.open(path)?.sync_all())
            .await
            .map_err(failed("A file could not be stored"))?
            .map_err(failed("A file could not be stored"))
    }

    /// Add its row, inside a transaction.
    pub fn record(&self, link: &Link) -> Result<()> {
        let size = i64::try_from(self.size).unwrap_or(i64::MAX);
        link.connection
            .execute(
                "INSERT OR IGNORE INTO _rusthost_files (id, size, media, created) \
                 VALUES (?1, ?2, ?3, unixepoch())",
                (&self.id, size, &self.media),
            )
            .map(drop)
            .map_err(|error| link.explain(&error))
    }

    /// Its row is committed, so it stays.
    pub fn committed(&self) {
        self.is_kept.store(true, Ordering::SeqCst);
        let target = self.store.folder.join(&self.id);
        if let Err(error) = fs::rename(self.incoming(), target) {
            log::warn!("A stored file will be moved at the next start: {error}");
        }
    }
}

impl Drop for NewFile {
    fn drop(&mut self) {
        if self.is_kept() {
            return;
        }
        self.store.release(self.size);
        match fs::remove_file(self.incoming()) {
            Err(error) if error.kind() != io::ErrorKind::NotFound => {
                log::warn!("A temporary file will be deleted at the next start: {error}");
            }
            _ => {}
        }
    }
}

impl Writer {
    pub async fn write(&mut self, bytes: &[u8]) -> Result<()> {
        let count = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
        self.new.store.reserve(count)?;
        self.new.size = self.new.size.saturating_add(count);
        self.file
            .write_all(bytes)
            .await
            .map_err(failed("An upload could not be written"))
    }

    pub async fn finish(mut self) -> Result<NewFile> {
        self.file
            .flush()
            .await
            .map_err(failed("An upload could not be written"))?;
        #[cfg(unix)]
        {
            let path = self.new.incoming();
            spawn_blocking(move || make_read_only(&path))
                .await
                .map_err(failed("An upload could not be written"))?
                .map_err(failed("An upload could not be written"))?;
        }
        Ok(self.new)
    }
}

/// The content never changes, and a job can use it without a copy. On Windows
/// a job gets a copy instead.
#[cfg(unix)]
fn make_read_only(path: &Path) -> io::Result<()> {
    use std::os::unix::fs::PermissionsExt as _;
    fs::set_permissions(path, fs::Permissions::from_mode(0o400))
}

/// A plain `type/subtype`. Whatever else a browser claims is not recorded.
fn clean_media(media: &str) -> String {
    let plain = media.split(';').next().unwrap_or_default().trim();
    let is_token = |part: &str| {
        !part.is_empty()
            && part
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || "!#$&^_.+-".contains(c))
    };
    let is_plain = plain.len() <= MAX_MEDIA_BYTES
        && plain
            .split_once('/')
            .is_some_and(|(kind, name)| is_token(kind) && is_token(name));
    if is_plain {
        plain.to_ascii_lowercase()
    } else {
        UNKNOWN_MEDIA.to_owned()
    }
}

/// Whether a browser may be told this type for a file of a visitor. Others,
/// such as HTML and SVG, could run as a page of the site.
pub fn is_harmless(media: &str) -> bool {
    matches!(
        media,
        "image/png"
            | "image/jpeg"
            | "image/gif"
            | "image/webp"
            | "image/avif"
            | "application/pdf"
            | "text/plain"
    ) || media.starts_with("video/")
        || media.starts_with("audio/")
}
