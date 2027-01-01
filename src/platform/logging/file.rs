//! A size-limited log file with numbered backups.
//!
//! Writing is best effort, but losses are counted and reported. Rotation is
//! safe to retry: it moves backups only as far as the first free slot, and a
//! file that was moved away but could not be replaced is reopened before
//! anything else is moved.

use std::{
    fmt,
    fs::{File, OpenOptions},
    io::{self, Write as _},
    path::{Path, PathBuf},
    time::{Duration, Instant},
};

/// An unbounded log can fill the disk.
const MAX_BYTES: u64 = 100 * 1024 * 1024;
const MAX_BACKUPS: u32 = 5;
/// The size is tracked in memory and corrected this often, in case another
/// program truncates the file.
const SIZE_CHECK_INTERVAL: u32 = 100;
/// Wait between attempts to rotate or reopen, so a full disk is not hammered.
const RETRY_INTERVAL: Duration = Duration::from_secs(1);
const NOTICE_INTERVAL: Duration = Duration::from_secs(300);

pub(super) struct RotatingFile {
    path: PathBuf,
    limit: u64,
    open: fn(&Path) -> io::Result<File>,
    /// `None` after the active file was moved to a backup and until a new one
    /// could be opened.
    file: Option<File>,
    size: u64,
    writes_since_check: u32,
    retry_at: Option<Instant>,
    health: Health,
}

/// Why a line was not written.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Fault {
    Write,
    Rotate,
    Reopen,
}

impl RotatingFile {
    pub(super) fn open(name: &'static str, path: &Path) -> io::Result<Self> {
        Self::with(name, path, MAX_BYTES, open_private)
    }

    /// The limit is smaller for plugin logs. Tests also use a small file and a
    /// failing disk.
    pub(super) fn with(
        name: &'static str,
        path: &Path,
        limit: u64,
        open: fn(&Path) -> io::Result<File>,
    ) -> io::Result<Self> {
        let file = open(path)?;
        Ok(Self {
            path: path.to_path_buf(),
            limit,
            open,
            size: file.metadata()?.len(),
            file: Some(file),
            writes_since_check: 0,
            retry_at: None,
            health: Health::new(name),
        })
    }

    #[must_use = "announce the notice after releasing any lock"]
    pub(super) fn write_line(&mut self, line: &str) -> Option<Notice> {
        self.write_line_at(line, Instant::now())
    }

    pub(super) fn write_line_at(&mut self, line: &str, now: Instant) -> Option<Notice> {
        let result = self.try_write(line, now);
        self.health.record(result, now)
    }

    /// Store everything written so far.
    #[must_use = "announce the notice after releasing any lock"]
    pub(super) fn sync(&mut self) -> Option<Notice> {
        let file = self.file.as_ref()?;
        file.sync_data().is_err().then_some(Notice::NotSynced {
            log: self.health.log,
        })
    }

    fn try_write(&mut self, line: &str, now: Instant) -> Result<(), Fault> {
        let bytes = u64::try_from(line.len())
            .unwrap_or(u64::MAX)
            .saturating_add(1);
        if self.file.is_none() {
            self.attempt(now, Fault::Reopen, Self::reopen)?;
        }
        self.refresh_size();
        if self.size > 0 && self.size.saturating_add(bytes) > self.limit {
            self.attempt(now, Fault::Rotate, Self::move_to_backup)?;
            self.attempt(now, Fault::Reopen, Self::reopen)?;
        }
        if self.size.saturating_add(bytes) > self.limit {
            return Err(Fault::Write);
        }
        let mut record = String::with_capacity(line.len().saturating_add(1));
        record.push_str(line);
        record.push('\n');
        let written = self
            .file
            .as_mut()
            .is_some_and(|file| file.write_all(record.as_bytes()).is_ok());
        if written {
            self.size = self.size.saturating_add(bytes);
            Ok(())
        } else {
            // Part of the line may be on disk, so measure before the next one.
            self.writes_since_check = SIZE_CHECK_INTERVAL;
            Err(Fault::Write)
        }
    }

    /// Run a step that touches directory entries, at most once per interval
    /// while it keeps failing.
    fn attempt(
        &mut self,
        now: Instant,
        fault: Fault,
        step: fn(&mut Self) -> io::Result<()>,
    ) -> Result<(), Fault> {
        if self.retry_at.is_some_and(|retry_at| now < retry_at) {
            return Err(fault);
        }
        if step(self).is_ok() {
            self.retry_at = None;
            Ok(())
        } else {
            self.retry_at = now.checked_add(RETRY_INTERVAL);
            Err(fault)
        }
    }

    fn refresh_size(&mut self) {
        self.writes_since_check = self.writes_since_check.saturating_add(1);
        if self.writes_since_check >= SIZE_CHECK_INTERVAL
            && let Some(metadata) = self.file.as_ref().and_then(|file| file.metadata().ok())
        {
            self.size = metadata.len();
            self.writes_since_check = 0;
        }
    }

    /// Free the first backup slot and move the active file into it.
    fn move_to_backup(&mut self) -> io::Result<()> {
        if !self.path.try_exists()? {
            // Someone moved or deleted it, so there is nothing to rotate.
            self.file = None;
            return Ok(());
        }
        // Without a free slot the last backup is replaced.
        let free = (1..MAX_BACKUPS)
            .find(|n| !self.backup(*n).exists())
            .unwrap_or(MAX_BACKUPS);
        // From the highest down, stopping at the first failure so that no
        // backup is overwritten by the one before it.
        for n in (1..free).rev() {
            std::fs::rename(self.backup(n), self.backup(n.saturating_add(1)))?;
        }
        std::fs::rename(&self.path, self.backup(1))?;
        self.file = None;
        Ok(())
    }

    fn reopen(&mut self) -> io::Result<()> {
        let file = (self.open)(&self.path)?;
        self.size = file.metadata()?.len();
        self.file = Some(file);
        self.writes_since_check = 0;
        Ok(())
    }

    fn backup(&self, n: u32) -> PathBuf {
        self.path.with_extension(format!("log.{n}"))
    }
}

/// Append only, and readable only by the owner.
pub(super) fn open_private(path: &Path) -> io::Result<File> {
    crate::platform::storage::files::check_private_file(path)?;
    let mut options = OpenOptions::new();
    options.create(true).append(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        options
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    options.open(path)
}

/// Turns individual results into at most one degradation notice per interval
/// and one recovery notice for each announced problem.
struct Health {
    log: &'static str,
    lost: u64,
    announced: bool,
    last_notice: Option<Instant>,
}

impl Health {
    const fn new(log: &'static str) -> Self {
        Self {
            log,
            lost: 0,
            announced: false,
            last_notice: None,
        }
    }

    fn record(&mut self, result: Result<(), Fault>, now: Instant) -> Option<Notice> {
        let log = self.log;
        if let Err(fault) = result {
            self.lost = self.lost.saturating_add(1);
            let due = self
                .last_notice
                .is_none_or(|last| now.duration_since(last) >= NOTICE_INTERVAL);
            return due.then(|| {
                self.announced = true;
                self.last_notice = Some(now);
                Notice::Degraded {
                    log,
                    fault,
                    lost: self.lost,
                }
            });
        }
        // A short relapse inside the interval stays quiet, but its losses are
        // kept for the next notice.
        std::mem::take(&mut self.announced).then(|| Notice::Recovered {
            log,
            lost: std::mem::take(&mut self.lost),
        })
    }
}

/// A message about a log file. It names no path and no system error text.
#[derive(Debug, PartialEq, Eq)]
pub(super) enum Notice {
    Degraded {
        log: &'static str,
        fault: Fault,
        lost: u64,
    },
    Recovered {
        log: &'static str,
        lost: u64,
    },
    NotSynced {
        log: &'static str,
    },
}

impl fmt::Display for Notice {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Degraded { log, fault, lost } => {
                let problem = match fault {
                    Fault::Write => "cannot be written",
                    Fault::Rotate => "is full and cannot be rotated",
                    Fault::Reopen => "cannot be reopened after rotation",
                };
                write!(
                    f,
                    "The {log} {problem}; {lost} lines lost so far. The server keeps running. Check disk space and permissions."
                )
            }
            Self::Recovered { log, lost } => {
                write!(
                    f,
                    "The {log} is being written again; {lost} lines were lost."
                )
            }
            Self::NotSynced { log } => {
                write!(f, "The end of the {log} may not have been saved to disk.")
            }
        }
    }
}

#[cfg(test)]
#[path = "../../tests/unit/logging/rotation.rs"]
mod tests;
