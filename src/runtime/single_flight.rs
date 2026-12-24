//! One background job at a time, with at most one queued request.

use std::sync::Arc;

use tokio::task::JoinHandle;

type Job<R, T> = Arc<dyn Fn(R) -> T + Send + Sync>;

/// Runs a blocking job without letting requests pile up behind it.
///
/// Repeated requests replace the queued one, so whatever changed before the
/// last request is always covered by a later run. The owner alone observes
/// results through [`Self::next`]: dropping it discards an unfinished result.
pub struct SingleFlight<R, T> {
    job: Job<R, T>,
    running: Option<JoinHandle<T>>,
    queued: Option<R>,
}

/// The job panicked or its runtime stopped.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct JobLost;

impl<R: Send + 'static, T: Send + 'static> SingleFlight<R, T> {
    pub fn new(job: impl Fn(R) -> T + Send + Sync + 'static) -> Self {
        Self {
            job: Arc::new(job),
            running: None,
            queued: None,
        }
    }

    pub fn request(&mut self, request: R) {
        if self.running.is_some() {
            self.queued = Some(request);
        } else {
            let job = Arc::clone(&self.job);
            self.running = Some(tokio::task::spawn_blocking(move || job(request)));
        }
    }

    pub const fn is_idle(&self) -> bool {
        self.running.is_none()
    }

    /// Wait for the running job, then start the queued request. Pends while
    /// idle. Cancel safe: an unfinished job stays owned by `self`.
    pub async fn next(&mut self) -> Result<T, JobLost> {
        let Some(running) = &mut self.running else {
            return std::future::pending().await;
        };
        let finished = running.await;
        self.running = None;
        if let Some(request) = self.queued.take() {
            self.request(request);
        }
        finished.map_err(|error| {
            log::debug!("Background job lost: {error}");
            JobLost
        })
    }
}

#[cfg(test)]
#[path = "../../tests/unit/runtime/single_flight.rs"]
mod tests;
