use std::{
    sync::{
        Arc,
        atomic::{AtomicU32, Ordering},
    },
    time::Duration,
};

use tokio::time::{sleep, timeout};

use super::{Reload, SiteReloads};

const INTERVAL: Duration = Duration::from_secs(30);

/// Every preparation fails, which must not change the schedule.
fn counted(interval_secs: u32) -> (SiteReloads, Arc<AtomicU32>) {
    let runs = Arc::new(AtomicU32::new(0));
    let count = Arc::clone(&runs);
    let reloads = SiteReloads::new(interval_secs, move || {
        let count = Arc::clone(&count);
        tokio::spawn(async move {
            count.fetch_add(1, Ordering::SeqCst);
            Reload::Application(Err("synthetic".to_owned()))
        })
    });
    (reloads, runs)
}

/// Detects scans that run although automatic rescans are off.
#[tokio::test(start_paused = true)]
async fn a_zero_interval_never_scans_by_itself() {
    let (mut reloads, runs) = counted(0);
    let day = Duration::from_hours(24);
    assert!(timeout(day, reloads.next()).await.is_err());
    assert_eq!(runs.load(Ordering::SeqCst), 0);
    reloads.request();
    assert!(matches!(
        reloads.next().await,
        Ok(Reload::Application(Err(_)))
    ));
    assert_eq!(runs.load(Ordering::SeqCst), 1);
}

/// Detects a burst of scans after missed intervals, a schedule that ends after
/// a failure, and a manual reload that does not restart the interval.
#[tokio::test(start_paused = true)]
async fn missed_intervals_cause_one_scan() {
    let (mut reloads, runs) = counted(30);
    sleep(INTERVAL.saturating_mul(10)).await;
    assert!(matches!(
        reloads.next().await,
        Ok(Reload::Application(Err(_)))
    ));
    let almost = INTERVAL.saturating_sub(Duration::from_secs(1));
    assert!(timeout(almost, reloads.next()).await.is_err());
    assert_eq!(runs.load(Ordering::SeqCst), 1);

    reloads.request();
    assert!(matches!(
        reloads.next().await,
        Ok(Reload::Application(Err(_)))
    ));
    assert!(timeout(almost, reloads.next()).await.is_err());
    assert_eq!(runs.load(Ordering::SeqCst), 2);
    assert!(timeout(INTERVAL, reloads.next()).await.is_ok());
    assert_eq!(runs.load(Ordering::SeqCst), 3);
}
