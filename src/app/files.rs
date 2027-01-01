//! Private files of an application.
//!
//! A new file is written to `files/incoming/`. A committed row in
//! `_rusthost_files` is what keeps it; only then it moves to `files/`. So a
//! crash at any moment leaves either a row whose file is found in one of the
//! two folders, or a leftover in `incoming/`, which the next start deletes.
//! Files outside `incoming/` are never deleted without being asked for.

use std::{
    collections::BTreeSet,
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
    platform::storage::{files, private_dir::restrict_to_owner},
    plugins::{
        endpoint::random_name,
        failure::{NOT_FOUND, Result, code, failed, refuse},
    },
};

pub const FOLDER: &str = "files";
pub(super) const INCOMING: &str = "incoming";
pub const UNKNOWN_MEDIA: &str = "application/octet-stream";
const MAX_MEDIA_BYTES: usize = 100;

/// Only the exact names generated here may cross from a request, directory
/// entry or restored SQLite row into either of the two file locations.
#[derive(PartialEq, Eq, PartialOrd, Ord)]
struct FileId(String);

impl FileId {
    fn new() -> io::Result<Self> {
        Ok(Self(format!("f_{}", random_name(16)?)))
    }

    fn parse(text: String) -> io::Result<Self> {
        if text.strip_prefix("f_").is_some_and(|hex| {
            hex.len() == 32 && hex.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
        }) {
            Ok(Self(text))
        } else {
            Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid stored file ID",
            ))
        }
    }
}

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
    id: FileId,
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
        store
            .recover(link)
            .map_err(failed("The stored files could not be prepared"))?;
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

    fn check_parents(&self) -> io::Result<()> {
        // app-data/, the app directory, files/ and incoming/.
        files::check_dirs(&self.folder.join(INCOMING), 4)
    }

    fn recover(&self, link: &Link) -> io::Result<()> {
        self.check_parents()?;
        let incoming = self.folder.join(INCOMING);
        let mut deleted = BTreeSet::new();
        let mut statement = link
            .connection
            .prepare("SELECT id, deleted FROM _rusthost_files WHERE deleted <> 0")
            .map_err(io::Error::other)?;
        let rows = statement
            .query_map((), |row| Ok((row.get(0)?, row.get::<_, i64>(1)?)))
            .map_err(io::Error::other)?;
        for row in rows {
            let (name, flag) = row.map_err(io::Error::other)?;
            if flag != 1 {
                return Err(io::Error::other("invalid stored file deletion flag"));
            }
            let id = FileId::parse(name)?;
            self.check_places(&id)?;
            deleted.insert(id);
        }
        drop(statement);

        // Preflight incoming files too. A bad destination must not be
        // discovered after an unrelated deletion has already been applied.
        let mut pending = Vec::new();
        if files::check_dir(&incoming)? {
            for entry in fs::read_dir(&incoming)? {
                let name = entry?
                    .file_name()
                    .into_string()
                    .map_err(|_name| io::Error::other("invalid incoming filename"))?;
                let id = FileId::parse(name)?;
                if !deleted.contains(&id) {
                    self.check_places(&id)?;
                    let kept = find(link, &id).map_err(io::Error::other)?.is_some();
                    pending.push((id, kept));
                }
            }
        }

        for folder in [&self.folder, &incoming] {
            files::create_dir_all(folder)?;
            restrict_to_owner(folder)?;
        }
        for id in deleted {
            self.erase(link, &id)?;
        }
        for (id, kept) in pending {
            let [stored, source] = self.check_places(&id)?;
            if kept {
                fs::rename(source, stored)?;
            } else {
                files::remove(&source)?;
            }
        }
        #[cfg(unix)]
        files::sync_parent(&incoming)?;
        Ok(())
    }

    /// Delete the content first: a row without a file can be finished later, a
    /// file without a row would stay for ever.
    fn erase(&self, link: &Link, id: &FileId) -> io::Result<()> {
        for path in self.check_places(id)? {
            files::remove(&path)?;
        }
        link.connection
            .execute(
                "DELETE FROM _rusthost_files WHERE id = ?1 AND deleted = 1",
                [&id.0],
            )
            .map(drop)
            .map_err(io::Error::other)
    }

    fn places(&self, id: &FileId) -> [PathBuf; 2] {
        [
            self.folder.join(&id.0),
            self.folder.join(INCOMING).join(&id.0),
        ]
    }

    fn check_places(&self, id: &FileId) -> io::Result<[PathBuf; 2]> {
        self.check_parents()?;
        let paths = self.places(id);
        let [stored, incoming] = &paths;
        files::reject_special(stored)?;
        files::reject_special(incoming)?;
        if incoming.try_exists()? && stored.try_exists()? {
            return Err(io::Error::other("both copies of a stored file are present"));
        }
        Ok(paths)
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

    fn new_file(self: &Arc<Self>, media: String) -> Result<NewFile> {
        let id = FileId::new().map_err(failed("A file could not be named"))?;
        self.check_places(&id)
            .map_err(failed("Invalid file store"))?;
        Ok(NewFile {
            store: Arc::clone(self),
            id,
            media,
            size: 0,
            is_kept: AtomicBool::new(false),
        })
    }

    pub async fn create(self: &Arc<Self>, media: &str) -> Result<Writer> {
        let (store, media) = (Arc::clone(self), clean_media(media));
        // Keep the cleanup guard with the actual creation, even if the
        // request stops waiting before this worker gets to run.
        spawn_blocking(move || {
            let new = store.new_file(media)?;
            let file = files::create_new_private(&new.incoming())
                .map_err(failed("A file could not be created"))?;
            Ok(Writer {
                file: tokio::fs::File::from_std(file),
                new,
            })
        })
        .await
        .map_err(failed("A file could not be created"))?
    }

    /// Take over a finished file, such as the output of a job. Blocking.
    pub fn adopt(self: &Arc<Self>, path: &Path, media: &str) -> Result<NewFile> {
        let not_taken = "An output file could not be stored";
        let size = fs::symlink_metadata(path).map_err(failed(not_taken))?.len();
        self.reserve(size)?;
        let mut new = match self.new_file(clean_media(media)) {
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
        let id = FileId::parse(id.to_owned())?;
        self.check_parents()?;
        let [stored, incoming] = self.places(&id);
        // It may move from one place to the other between two looks.
        for path in [&stored, &incoming, &stored] {
            files::reject_special(path)?;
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
        let id = FileId::parse(id.to_owned()).map_err(|_error| no_file(id))?;
        database
            .read(cancel, move |link| {
                find(link, &id)
                    .map_err(|error| link.explain(&error))?
                    .ok_or_else(|| no_file(&id.0))
            })
            .await
    }

    pub async fn delete(
        self: &Arc<Self>,
        database: &Database,
        cancel: &CancellationToken,
        id: &str,
    ) -> Result<()> {
        let store = Arc::clone(self);
        let id = FileId::parse(id.to_owned()).map_err(|_error| no_file(id))?;
        database
            .write(cancel, move |link| {
                let found = find(link, &id)
                    .map_err(|error| link.explain(&error))?
                    .ok_or_else(|| no_file(&id.0))?;
                store
                    .check_places(&id)
                    .map_err(failed("Invalid file store"))?;
                link.connection
                    .execute(
                        "UPDATE _rusthost_files SET deleted = 1 WHERE id = ?1",
                        [&id.0],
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

fn find(link: &Link, id: &FileId) -> rusqlite::Result<Option<Stored>> {
    link.connection
        .query_row(
            "SELECT id, size, media FROM _rusthost_files WHERE id = ?1 AND deleted = 0",
            [&id.0],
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
    pub fn id(&self) -> &str {
        &self.id.0
    }

    pub const fn size(&self) -> u64 {
        self.size
    }

    fn incoming(&self) -> PathBuf {
        self.store.folder.join(INCOMING).join(self.id())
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
                (self.id(), size, &self.media),
            )
            .map(drop)
            .map_err(|error| link.explain(&error))
    }

    /// Its row is committed, so it stays.
    pub fn committed(&self) {
        self.is_kept.store(true, Ordering::SeqCst);
        let target = self.store.folder.join(self.id());
        if let Err(error) = self
            .store
            .check_places(&self.id)
            .and_then(|_| fs::rename(self.incoming(), target))
        {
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
        match self
            .store
            .check_parents()
            .and_then(|()| fs::remove_file(self.incoming()))
        {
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
