use std::sync::{
    Arc, Mutex, PoisonError,
    mpsc::{Receiver, channel},
};

use super::SingleFlight;

/// Detects reloads or reports that pile up, run in parallel, or are lost while
/// an earlier one is still running.
#[tokio::test]
async fn requests_made_during_a_job_collapse_into_the_latest()
-> Result<(), Box<dyn std::error::Error>> {
    let (release, gate) = channel::<()>();
    let gate: Mutex<Receiver<()>> = Mutex::new(gate);
    let mut jobs = SingleFlight::new(move |request: u8| {
        let _ = gate.lock().unwrap_or_else(PoisonError::into_inner).recv();
        request
    });
    for request in [1, 2, 3] {
        jobs.request(request);
    }
    // Dropping a wait, as `select!` does, must not lose the running job.
    assert!(
        tokio::time::timeout(std::time::Duration::from_millis(10), jobs.next())
            .await
            .is_err()
    );
    release.send(())?;
    release.send(())?;
    assert_eq!(jobs.next().await.ok(), Some(1));
    assert_eq!(jobs.next().await.ok(), Some(3));
    assert!(jobs.is_idle());
    Ok(())
}

/// Detects a panicking job that blocks every later request.
#[tokio::test]
async fn a_lost_job_is_reported_and_the_next_one_runs() {
    let healthy = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let mut jobs = SingleFlight::new({
        let healthy = Arc::clone(&healthy);
        move |()| {
            assert!(
                healthy.load(std::sync::atomic::Ordering::SeqCst),
                "expected"
            );
        }
    });
    jobs.request(());
    assert!(jobs.next().await.is_err());
    healthy.store(true, std::sync::atomic::Ordering::SeqCst);
    jobs.request(());
    assert!(jobs.next().await.is_ok());
}
