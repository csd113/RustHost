//! How often a persistent plugin may fail before it stays stopped.

use std::{collections::VecDeque, time::Duration};

use tokio::time::Instant;

/// Provisional: this many restarts within the window.
const MAX_RESTARTS: usize = 5;
const WINDOW: Duration = Duration::from_mins(10);
const FIRST_DELAY: Duration = Duration::from_millis(500);

#[derive(Default)]
pub struct RestartBudget {
    failures: VecDeque<Instant>,
}

impl RestartBudget {
    /// Note a failure, and return how long to wait before the next start.
    /// `None` means the budget is used up.
    pub fn failed(&mut self, now: Instant) -> Option<Duration> {
        self.failures
            .retain(|failure| now.duration_since(*failure) < WINDOW);
        if self.failures.len() >= MAX_RESTARTS {
            return None;
        }
        let doublings = u32::try_from(self.failures.len()).unwrap_or(u32::MAX);
        self.failures.push_back(now);
        Some(FIRST_DELAY.saturating_mul(2_u32.saturating_pow(doublings)))
    }

    pub const fn count(&self) -> usize {
        self.failures.len()
    }
}
