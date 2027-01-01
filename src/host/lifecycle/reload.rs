//! When to prepare a replacement site generation.

use std::{sync::Arc, time::Duration};

use tokio::{task::JoinHandle, time::Instant};

use crate::{
    host::runtime::single_flight::{JobLost, SingleFlight},
    server::site::SiteSnapshot,
};

pub(super) enum Reload {
    Static(crate::Result<Arc<SiteSnapshot>>),
    Application(Result<(), String>),
}

/// Explicit and periodic reloads, prepared one at a time off the event loop.
///
/// Requests made while a preparation runs merge into one following run. The
/// caller publishes static snapshots. Application changes are completed by
/// the shared manager under its normal lifecycle and shutdown checks.
pub(super) struct SiteReloads {
    jobs: SingleFlight<(), Reload>,
    interval: Option<Duration>,
    next_automatic: Option<Instant>,
}

impl SiteReloads {
    /// `interval_secs` of zero disables periodic reloads.
    pub(super) fn new(
        interval_secs: u32,
        launch: impl Fn() -> JoinHandle<Reload> + Send + Sync + 'static,
    ) -> Self {
        let interval = (interval_secs != 0).then(|| Duration::from_secs(u64::from(interval_secs)));
        Self {
            jobs: SingleFlight::with_launcher(move |()| launch()),
            interval,
            next_automatic: interval.and_then(|interval| Instant::now().checked_add(interval)),
        }
    }

    pub(super) async fn drain(&mut self) {
        while !self.jobs.is_idle() {
            drop(self.jobs.next().await);
        }
    }

    pub(super) fn request(&mut self) {
        self.jobs.request(());
    }

    /// The next finished preparation. Cancel safe.
    pub(super) async fn next(&mut self) -> Result<Reload, JobLost> {
        if self.jobs.is_idle() {
            match self.next_automatic {
                Some(due) => tokio::time::sleep_until(due).await,
                None => return std::future::pending().await,
            }
            self.jobs.request(());
        }
        let prepared = self.jobs.next().await;
        // Measured from completion, so a slow scan cannot run back to back.
        self.next_automatic = self
            .interval
            .and_then(|interval| Instant::now().checked_add(interval));
        prepared
    }
}

#[cfg(test)]
#[path = "../../tests/unit/lifecycle/reload.rs"]
mod tests;
