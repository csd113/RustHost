//! Privacy-preserving counters shown on the dashboard. Nothing is persisted.

use std::{
    collections::hash_map::RandomState,
    hash::{BuildHasher as _, Hash},
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    time::{Duration, Instant},
};

pub type SharedMetrics = Arc<Metrics>;

/// Visitor identity used only to derive a randomly keyed in-memory hash.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum VisitorIdentity {
    /// A clearnet visitor represented by the best available remote IP.
    Clearnet(std::net::IpAddr),
    /// Tor ingress has no stable client identity without invasive tracking.
    TorAnonymous,
}

// ─── Metrics ────────────────────────────────────────────────────────────────

/// Maximum retained visitor hashes. At capacity the count is a lifetime lower bound.
pub const MAX_TRACKED_VISITORS: usize = 65_536;

/// Hot-path request counters. Updated via atomics so the HTTP handler
/// takes no lock to count a request.
pub struct Metrics {
    started_at: Instant,
    pub requests: AtomicU64,
    pub errors: AtomicU64,
    visitor_hasher: RandomState,
    visitor_keys: std::sync::Mutex<std::collections::HashSet<u64>>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MetricsSnapshot {
    pub requests: u64,
    pub errors: u64,
    pub unique_visitors: usize,
    pub uptime: Duration,
}

impl Metrics {
    pub fn new() -> Self {
        Self {
            started_at: Instant::now(),
            requests: AtomicU64::new(0),
            errors: AtomicU64::new(0),
            visitor_hasher: RandomState::new(),
            visitor_keys: std::sync::Mutex::new(std::collections::HashSet::new()),
        }
    }

    pub fn add_request(&self) {
        self.requests.fetch_add(1, Ordering::Relaxed);
    }

    pub fn add_error(&self) {
        self.errors.fetch_add(1, Ordering::Relaxed);
    }

    pub fn add_unique_visitor(&self, identity: VisitorIdentity) {
        let key = self.visitor_hasher.hash_one(identity);
        let mut keys = self
            .visitor_keys
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if keys.len() < MAX_TRACKED_VISITORS {
            keys.insert(key);
        }
    }

    pub fn snapshot(&self) -> MetricsSnapshot {
        MetricsSnapshot {
            requests: self.requests.load(Ordering::Relaxed),
            errors: self.errors.load(Ordering::Relaxed),
            unique_visitors: self
                .visitor_keys
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .len(),
            uptime: self.started_at.elapsed(),
        }
    }
}

impl Default for Metrics {
    fn default() -> Self {
        Self::new()
    }
}

// ─── Helpers ────────────────────────────────────────────────────────────────

pub fn format_bytes(bytes: u64) -> String {
    const KB: u64 = 1_024;
    const MB: u64 = 1_024 * KB;
    const GB: u64 = 1_024 * MB;

    let (unit, label) = if bytes >= GB {
        (GB, "GB")
    } else if bytes >= MB {
        (MB, "MB")
    } else if bytes >= KB {
        (KB, "KB")
    } else {
        return format!("{bytes} B");
    };

    // Widen before scaling so even u64::MAX fits. Round ties to even, as in
    // Rust's one-decimal formatting, without losing low bits on large sites.
    let scaled = u128::from(bytes) * 10;
    let unit = u128::from(unit);
    let mut tenths = scaled / unit;
    let remainder = scaled % unit;
    if remainder > unit / 2 || (remainder == unit / 2 && !tenths.is_multiple_of(2)) {
        tenths += 1;
    }
    format!("{}.{} {label}", tenths / 10, tenths % 10)
}

pub fn format_uptime(duration: Duration) -> String {
    const SECS_PER_MINUTE: u64 = 60;
    const SECS_PER_HOUR: u64 = 60 * SECS_PER_MINUTE;
    const SECS_PER_DAY: u64 = 24 * SECS_PER_HOUR;

    let total = duration.as_secs();
    let days = total / SECS_PER_DAY;
    let hours = (total % SECS_PER_DAY) / SECS_PER_HOUR;
    let minutes = (total % SECS_PER_HOUR) / SECS_PER_MINUTE;
    let seconds = total % SECS_PER_MINUTE;

    if days > 0 {
        format!("{days}d {hours:02}h {minutes:02}m {seconds:02}s")
    } else if hours > 0 {
        format!("{hours}h {minutes:02}m {seconds:02}s")
    } else if minutes > 0 {
        format!("{minutes}m {seconds:02}s")
    } else {
        format!("{seconds:02}s")
    }
}

#[cfg(test)]
mod tests {
    use super::format_bytes;

    #[test]
    fn byte_display_preserves_units_and_rounds_ties_to_even() {
        assert_eq!(format_bytes(1023), "1023 B");
        assert_eq!(format_bytes(1024), "1.0 KB");
        assert_eq!(format_bytes(1280), "1.2 KB");
        assert_eq!(format_bytes(1792), "1.8 KB");
        assert_eq!(format_bytes(1 << 20), "1.0 MB");
        assert_eq!(format_bytes(1 << 30), "1.0 GB");
        assert_eq!(format_bytes(u64::MAX), "17179869184.0 GB");
    }
}
