use std::{
    fs::{self, File},
    io,
    path::Path,
    time::Instant,
};

use super::{
    Fault, MAX_BACKUPS, NOTICE_INTERVAL, Notice, RETRY_INTERVAL, RotatingFile, open_private,
};
use crate::test_support::TestSite;

type TestResult = Result<(), Box<dyn std::error::Error>>;
const LOG: &str = "test log";

/// Opens normally unless a file named `blocked` exists beside the log.
fn open_unless_blocked(path: &Path) -> io::Result<File> {
    if path.with_file_name("blocked").exists() {
        return Err(io::ErrorKind::StorageFull.into());
    }
    open_private(path)
}

fn later(now: Instant, by: std::time::Duration) -> Result<Instant, &'static str> {
    now.checked_add(by).ok_or("clock overflow")
}

/// Detects a restart that forgets the size of an existing log and grows it past
/// the limit, and a rotation that loses or reorders backups.
#[test]
fn an_existing_file_counts_toward_the_limit_and_backups_stay_in_order() -> TestResult {
    let dir = TestSite::new()?;
    let path = dir.write("app.log", "12345678\n")?;
    let mut log = RotatingFile::with(LOG, &path, 10, open_private)?;
    for n in 0..=MAX_BACKUPS {
        assert_eq!(log.write_line(&format!("line {n}")), None);
    }
    assert_eq!(fs::read_to_string(&path)?, format!("line {MAX_BACKUPS}\n"));
    for n in 1..=MAX_BACKUPS {
        let expected = format!("line {}\n", MAX_BACKUPS.saturating_sub(n));
        assert_eq!(fs::read_to_string(log.backup(n))?, expected);
    }
    Ok(())
}

/// Detects retries that push good backups out while the active file is missing
/// or cannot be moved, repeated notices, and a log that never recovers.
#[test]
fn failed_rotation_keeps_backups_and_recovers_once() -> TestResult {
    let dir = TestSite::new()?;
    let path = dir.write("app.log", "active 1\n")?;
    let mut log = RotatingFile::with(LOG, &path, 10, open_unless_blocked)?;
    fs::write(log.backup(1), "older\n")?;
    let blocked = dir.write("blocked", "")?;
    let mut now = Instant::now();

    assert_eq!(
        log.write_line_at("lost 1", now),
        Some(Notice::Degraded {
            log: LOG,
            fault: Fault::Reopen,
            lost: 1
        })
    );
    for _ in 0..10 {
        now = later(now, RETRY_INTERVAL)?;
        assert_eq!(log.write_line_at("lost", now), None);
    }
    assert!(!path.exists());
    assert_eq!(fs::read_to_string(log.backup(1))?, "active 1\n");
    assert_eq!(fs::read_to_string(log.backup(2))?, "older\n");
    assert!(!log.backup(3).exists());

    fs::remove_file(&blocked)?;
    now = later(now, RETRY_INTERVAL)?;
    assert_eq!(
        log.write_line_at("back", now),
        Some(Notice::Recovered { log: LOG, lost: 11 })
    );
    assert_eq!(fs::read_to_string(&path)?, "back\n");

    // An active file that someone else moved is replaced, not rotated.
    fs::rename(&path, dir.path("elsewhere"))?;
    assert_eq!(log.write_line_at("too long", now), None);
    assert_eq!(fs::read_to_string(&path)?, "too long\n");
    assert_eq!(fs::read_to_string(log.backup(1))?, "active 1\n");
    Ok(())
}

/// Detects a backup overwritten because the one after it could not be moved.
#[test]
fn a_backup_that_cannot_move_stops_the_rotation() -> TestResult {
    let dir = TestSite::new()?;
    let path = dir.write("app.log", "active 1\n")?;
    let mut log = RotatingFile::with(LOG, &path, 10, open_private)?;
    for n in 1..MAX_BACKUPS {
        fs::write(log.backup(n), n.to_string())?;
    }
    // A directory with content cannot be replaced by a file.
    fs::create_dir(log.backup(MAX_BACKUPS))?;
    fs::write(log.backup(MAX_BACKUPS).join("kept"), "")?;
    let mut now = Instant::now();
    for _ in 0..3 {
        let notice = log.write_line_at("too long", now);
        assert!(matches!(
            notice,
            Some(Notice::Degraded {
                log: LOG,
                fault: Fault::Rotate,
                lost: _
            })
        ));
        now = later(now, NOTICE_INTERVAL)?;
    }
    for n in 1..MAX_BACKUPS {
        assert_eq!(fs::read_to_string(log.backup(n))?, n.to_string());
    }
    assert_eq!(fs::read_to_string(&path)?, "active 1\n");
    Ok(())
}

/// Detects write errors that are swallowed instead of counted and announced.
#[test]
fn a_failed_append_is_counted_and_announced_at_a_bounded_rate() -> TestResult {
    let dir = TestSite::new()?;
    let path = dir.write("app.log", "")?;
    let mut log = RotatingFile::with(LOG, &path, 1_000, |path| File::open(path))?;
    let now = Instant::now();
    let degraded = |lost| {
        Some(Notice::Degraded {
            log: LOG,
            fault: Fault::Write,
            lost,
        })
    };
    assert_eq!(log.write_line_at("one", now), degraded(1));
    assert_eq!(log.write_line_at("two", now), None);
    let now = later(now, NOTICE_INTERVAL)?;
    assert_eq!(log.write_line_at("three", now), degraded(3));
    Ok(())
}
