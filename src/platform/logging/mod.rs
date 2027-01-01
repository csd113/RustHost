//! Application and access logs.
//!
//! Application records go to the log file, when enabled, and to a short in-memory
//! history for the console. Trouble with a log file never stops the server: it
//! is reported as a [`file::Notice`] outside every lock, not through `log!`,
//! which would re-enter the failing writer.

mod access;
mod file;
mod plugin;

use std::{
    collections::VecDeque,
    io::Write as _,
    path::Path,
    sync::{
        Mutex, PoisonError,
        atomic::{AtomicBool, Ordering},
    },
};

use log::{Level, LevelFilter, Log, Metadata, Record};

pub use access::{AccessRecord, init_access_log, log_access, shutdown_access_log};
use file::RotatingFile;
pub use plugin::PluginLog;

use crate::{
    AppError, Result,
    host::config::LoggingConfig,
    platform::{os::local_time, storage::private_dir::restrict_to_owner},
};

const HISTORY_LINES: usize = 1_000;

static HISTORY: Mutex<VecDeque<String>> = Mutex::new(VecDeque::new());

/// Set while the console owns the terminal, where standard error would draw
/// over the screen. Notices then appear only in the log view.
static TERMINAL_IN_USE: AtomicBool = AtomicBool::new(false);

pub fn set_terminal_in_use(in_use: bool) {
    TERMINAL_IN_USE.store(in_use, Ordering::SeqCst);
}

/// The most recent `limit` lines, for the console log view.
pub fn recent_lines(limit: usize) -> Vec<String> {
    let history = HISTORY.lock().unwrap_or_else(PoisonError::into_inner);
    let start = history.len().saturating_sub(limit);
    history.range(start..).cloned().collect()
}

fn remember(line: String) {
    let mut history = HISTORY.lock().unwrap_or_else(PoisonError::into_inner);
    if history.len() >= HISTORY_LINES {
        history.pop_front();
    }
    history.push_back(line);
}

/// Tell the operator about a log file problem. Call with no logger lock held.
fn announce(notice: &file::Notice) {
    remember(format_line(Level::Warn, &notice.to_string()));
    if !TERMINAL_IN_USE.load(Ordering::SeqCst) {
        let _ = writeln!(std::io::stderr(), "RustHost: {notice}");
    }
}

struct Logger {
    max_level: LevelFilter,
    /// `None` when `logging.enabled = false`.
    file: Option<Mutex<RotatingFile>>,
}

impl Logger {
    /// Run `action` on the file and announce its notice after unlocking.
    fn with_file(&self, action: impl FnOnce(&mut RotatingFile) -> Option<file::Notice>) {
        let Some(file) = &self.file else {
            return;
        };
        let notice = action(&mut file.lock().unwrap_or_else(PoisonError::into_inner));
        if let Some(notice) = notice {
            announce(&notice);
        }
    }
}

impl Log for Logger {
    fn enabled(&self, metadata: &Metadata) -> bool {
        if metadata.level() > self.max_level {
            return false;
        }
        // Dependency records can carry raw request headers, peer addresses or other visitor identifiers.
        // This privacy boundary is unconditional, including at trace level.
        let target = metadata.target();
        target == "rusthost" || target.starts_with("rusthost::")
    }

    fn log(&self, record: &Record) {
        if !self.enabled(record.metadata()) {
            return;
        }
        let line = format_line(record.level(), &record.args().to_string());
        self.with_file(|file| file.write_line(&line));
        remember(line);
    }

    fn flush(&self) {
        self.with_file(RotatingFile::sync);
    }
}

/// Ask the operating system to store everything written so far.
pub fn flush() {
    log::logger().flush();
}

/// Install the process-wide logger.
///
/// # Errors
/// Returns an error if the log directory cannot be prepared, the log file
/// cannot be opened, or a logger is already installed.
pub fn init(config: &LoggingConfig, data_dir: &Path) -> Result<()> {
    let max_level: LevelFilter = config.level.into();
    let file = if config.enabled {
        Some(Mutex::new(open_log(
            "application log",
            &data_dir.join(&config.file),
        )?))
    } else {
        None
    };
    log::set_logger(Box::leak(Box::new(Logger { max_level, file })))
        .map_err(|e| AppError::LogInit(format!("Failed to set global logger: {e}")))?;
    log::set_max_level(max_level);
    Ok(())
}

/// Prepare a private directory and open a log inside it.
fn open_log(name: &'static str, path: &Path) -> Result<RotatingFile> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
        // The default umask would let other local users read the logs.
        restrict_to_owner(parent).map_err(|error| {
            AppError::LogInit(format!(
                "Cannot restrict log directory {}: {error}",
                parent.display()
            ))
        })?;
    }
    RotatingFile::open(name, path).map_err(|error| {
        AppError::LogInit(format!("Cannot open {name} {}: {error}", path.display()))
    })
}

fn format_line(level: Level, message: &str) -> String {
    let (hour, minute, second) = local_time::now().to_hms();
    let level = match level {
        Level::Trace => "TRACE",
        Level::Debug => "DEBUG",
        Level::Info => "INFO ",
        Level::Warn => "WARN ",
        Level::Error => "ERROR",
    };
    format!("[{level}] [{hour:02}:{minute:02}:{second:02}] {message}")
}

#[cfg(test)]
#[path = "../../tests/unit/logging/privacy.rs"]
mod privacy_tests;
