//! The HTTP access log, written by its own thread behind a bounded queue.

use std::{
    path::Path,
    sync::{
        Arc, Mutex, PoisonError,
        atomic::{AtomicU64, Ordering},
        mpsc::{Receiver, SyncSender, sync_channel},
    },
    thread,
    time::{Duration, Instant},
};

use time::macros::format_description;

use super::{announce, file::RotatingFile, open_log};
use crate::{
    AppError, Result,
    host::config::LoggingConfig,
    platform::{os::local_time, storage::layout},
};

const QUEUE_CAPACITY: usize = 4_096;
const DROP_REPORT_INTERVAL: Duration = Duration::from_secs(60);

static ACCESS_LOG: Mutex<Option<AccessLog>> = Mutex::new(None);

/// A request summary with only server-controlled fields.
pub struct AccessRecord {
    pub status: u16,
    pub bytes_sent: Option<u64>,
}

impl std::fmt::Display for AccessRecord {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let now = local_time::now()
            .format(format_description!(
                "[day]/[month repr:short]/[year]:[hour]:[minute]:[second] [offset_hour sign:mandatory][offset_minute]"
            ))
            .unwrap_or_else(|_| "-".to_owned());
        write!(f, "- - - [{now}] \"-\" {} ", self.status)?;
        match self.bytes_sent {
            Some(bytes) => write!(f, "{bytes}"),
            None => f.write_str("-"),
        }?;
        f.write_str(" \"-\" \"-\"")
    }
}

struct AccessLog {
    lines: SyncSender<String>,
    dropped: Arc<AtomicU64>,
    writer: thread::JoinHandle<()>,
}

/// Start the access log, unless logging is disabled.
///
/// # Errors
/// Returns an error if the log cannot be opened or its thread cannot start.
pub fn init_access_log(config: &LoggingConfig, data_dir: &Path) -> Result<()> {
    shutdown_access_log();
    if !config.enabled {
        return Ok(());
    }
    let file = open_log("access log", &layout::access_log(data_dir))?;
    let (lines, queue) = sync_channel(QUEUE_CAPACITY);
    let dropped = Arc::new(AtomicU64::new(0));
    let writer = thread::Builder::new()
        .name("rusthost-access-log".into())
        .spawn({
            let dropped = Arc::clone(&dropped);
            move || write_queue(&queue, file, &dropped)
        })
        .map_err(|e| AppError::LogInit(format!("Cannot start the access log thread: {e}")))?;
    *ACCESS_LOG.lock().unwrap_or_else(PoisonError::into_inner) = Some(AccessLog {
        lines,
        dropped,
        writer,
    });
    Ok(())
}

/// Queue one record. Never waits: a full queue drops the record and counts it.
pub fn log_access(record: &AccessRecord) {
    // Formatting reads the clock and allocates, so do it before locking.
    let line = record.to_string();
    let log = ACCESS_LOG.lock().unwrap_or_else(PoisonError::into_inner);
    if let Some(log) = log.as_ref()
        && log.lines.try_send(line).is_err()
    {
        log.dropped.fetch_add(1, Ordering::Relaxed);
    }
}

/// Write everything still queued and close the access log.
pub fn shutdown_access_log() {
    let log = ACCESS_LOG
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .take();
    if let Some(log) = log {
        // Closing the channel lets the writer finish its backlog and stop.
        drop(log.lines);
        if log.writer.join().is_err() {
            log::warn!("The access log thread stopped unexpectedly");
        }
    }
}

fn write_queue(queue: &Receiver<String>, mut file: RotatingFile, dropped: &AtomicU64) {
    let mut last_report: Option<Instant> = None;
    for line in queue {
        if let Some(notice) = file.write_line(&line) {
            announce(&notice);
        }
        if last_report.is_none_or(|last| last.elapsed() >= DROP_REPORT_INTERVAL)
            && report_dropped(dropped)
        {
            last_report = Some(Instant::now());
        }
    }
    report_dropped(dropped);
    if let Some(notice) = file.sync() {
        announce(&notice);
    }
}

/// Lines lost to a full queue, reported apart from lines the file refused.
fn report_dropped(dropped: &AtomicU64) -> bool {
    let count = dropped.swap(0, Ordering::Relaxed);
    if count > 0 {
        log::warn!("Dropped {count} access log entries because the queue was full");
    }
    count > 0
}
