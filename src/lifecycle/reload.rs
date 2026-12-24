//! When to prepare a replacement site generation.

use std::{sync::Arc, time::Duration};

use tokio::time::Instant;

use crate::{Result, runtime::single_flight::SingleFlight, site::SiteSnapshot};

type Prepared = std::result::Result<Arc<SiteSnapshot>, String>;

/// Explicit and periodic reloads, prepared one at a time off the event loop.
///
/// Requests made while a preparation runs merge into one following run. The
/// caller publishes what [`Self::next`] returns, so once the event loop ends
/// a late preparation can no longer replace the site.
pub(super) struct SiteReloads {
    jobs: SingleFlight<(), Prepared>,
    interval: Option<Duration>,
    next_automatic: Option<Instant>,
}

impl SiteReloads {
    /// `interval_secs` of zero disables periodic reloads.
    pub(super) fn new(
        interval_secs: u32,
        prepare: impl Fn() -> Result<Arc<SiteSnapshot>> + Send + Sync + 'static,
    ) -> Self {
        let interval = (interval_secs != 0).then(|| Duration::from_secs(u64::from(interval_secs)));
        Self {
            jobs: SingleFlight::new(move |()| prepare().map_err(|error| error.to_string())),
            interval,
            next_automatic: interval.and_then(|interval| Instant::now().checked_add(interval)),
        }
    }

    pub(super) fn request(&mut self) {
        self.jobs.request(());
    }

    /// The next finished preparation. Cancel safe.
    pub(super) async fn next(&mut self) -> Prepared {
        if self.jobs.is_idle() {
            match self.next_automatic {
                Some(due) => tokio::time::sleep_until(due).await,
                None => return std::future::pending().await,
            }
            self.jobs.request(());
        }
        let prepared = self
            .jobs
            .next()
            .await
            .unwrap_or_else(|_lost| Err("site preparation stopped unexpectedly".to_owned()));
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
