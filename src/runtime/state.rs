//! # Application State
//! Defines [`AppState`] — the single source of truth for all runtime values.
//! Wrapped in [`SharedState`] (`Arc<RwLock<AppState>>`) so every subsystem
//! can read and write it safely across async tasks and std threads.
//!
//! Hot-path counters (request / error counts) live on [`Metrics`] behind
//! atomics so the server never acquires a lock per request.

use std::sync::{
    Arc,
    atomic::{AtomicU64, Ordering},
};
use std::{
    collections::hash_map::RandomState,
    hash::{BuildHasher as _, Hash},
    time::{Duration, Instant},
};
use tokio::sync::RwLock;

use crate::console::menu::MenuState;

// ─── Type aliases ───────────────────────────────────────────────────────────

/// Thread- and task-safe handle to the shared application state.
pub type SharedState = Arc<RwLock<AppState>>;

/// Thread- and task-safe handle to the hot-path request metrics.
pub type SharedMetrics = Arc<Metrics>;

/// Runtime visitor identity used only to derive an in-memory counter key.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum VisitorIdentity {
    /// A clearnet visitor represented by the best available remote IP.
    Clearnet(std::net::IpAddr),
    /// Tor ingress does not expose a stable client identity without invasive tracking.
    TorAnonymous,
}

// ─── Enums ──────────────────────────────────────────────────────────────────

/// Current state of the Tor subsystem.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TorStatus {
    /// `[tor] enabled = false` in config.
    Disabled,
    /// Tor bootstrapping; waiting to connect to the network.
    Starting,
    /// Arti has provided a service address and the local relay is forwarding.
    Ready,
    /// Tor failed; the inner `String` is a brief human-readable reason
    /// (e.g. `"bootstrap failed"`, `"stream ended"`) shown in the dashboard.
    Failed(String),
}

/// Describes the active TLS certificate type for the dashboard.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CertStatus {
    /// TLS not yet initialised or disabled.
    Unknown,
    /// Auto-generated self-signed certificate (local dev).
    SelfSigned,
    /// Let's Encrypt certificate managed by `rustls-acme`.
    Acme { domain: String },
    /// Manually supplied PEM certificate.
    Manual,
}

/// Which screen the console is currently showing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConsoleMode {
    /// Main status dashboard (default).
    Dashboard,
    /// Vertical navigation menu and its active page views.
    Menu,
    /// Scrolling log view (toggled by L).
    LogView,
    /// Key-binding help overlay (toggled by H).
    Help,
    /// Quit confirmation prompt (shown after pressing Q).
    ConfirmQuit,
    /// Shutdown is underway after the quit prompt was confirmed.
    ShuttingDown,
}

// ─── AppState ───────────────────────────────────────────────────────────────

/// All mutable runtime values that the console and subsystems share.
///
/// Read-heavy; guarded by a [`tokio::sync::RwLock`] so multiple readers
/// (render loop, key handler) never block each other.
#[derive(Debug, Clone)]
pub struct AppState {
    /// Port the HTTP server is actually listening on (may differ from config
    /// if `auto_port_fallback` kicked in).
    pub actual_port: u16,

    /// Whether the HTTP server is accepting connections.
    pub server_running: bool,

    /// Whether startup completed enough for the process to serve normal traffic.
    pub runtime_ready: bool,

    /// Current phase of the Tor lifecycle.
    pub tor_status: TorStatus,

    /// `.onion` hostname (present only when `tor_status == Ready`).
    pub onion_address: Option<String>,

    /// Number of files found in the site directory.
    pub site_file_count: u32,

    /// Total size of all files in the site directory, in bytes.
    pub site_total_bytes: u64,

    /// Which console screen is active.
    pub console_mode: ConsoleMode,

    /// State for the console menu index and its active page view.
    pub menu: MenuState,

    /// Whether the HTTPS server is currently accepting connections.
    pub tls_running: bool,

    /// Port the HTTPS server is listening on (set after TLS bind succeeds).
    pub tls_port: Option<u16>,

    /// Describes the active certificate type for the dashboard.
    pub tls_cert_status: CertStatus,

    /// Short operator-facing status line shown in the dashboard.
    pub status_message: Option<StatusMessage>,
}

impl AppState {
    #[must_use]
    pub const fn new() -> Self {
        Self {
            actual_port: 0,
            server_running: false,
            runtime_ready: false,
            tor_status: TorStatus::Starting,
            onion_address: None,
            site_file_count: 0,
            site_total_bytes: 0,
            console_mode: ConsoleMode::Dashboard,
            menu: MenuState::new(),
            tls_running: false,
            tls_port: None,
            tls_cert_status: CertStatus::Unknown,
            status_message: None,
        }
    }

    #[must_use]
    pub fn visible_status_message(&self) -> Option<&str> {
        self.status_message
            .as_ref()
            .filter(|message| !message.is_expired())
            .map(StatusMessage::text)
    }
}

impl Default for AppState {
    fn default() -> Self {
        Self::new()
    }
}

// ─── Metrics ────────────────────────────────────────────────────────────────

/// Maximum retained visitor hashes. At capacity the count is a lifetime lower bound.
pub const MAX_TRACKED_VISITORS: usize = 65_536;

/// Hot-path request counters. Updated via atomics so the HTTP handler
/// never needs to acquire a lock on [`AppState`].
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
    #[must_use]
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

#[derive(Debug, Clone)]
pub struct StatusMessage {
    text: String,
    expires_at: Option<Instant>,
}

impl StatusMessage {
    #[must_use]
    pub fn persistent(text: impl Into<String>) -> Self {
        Self {
            text: text.into(),
            expires_at: None,
        }
    }

    #[must_use]
    pub fn temporary(text: impl Into<String>, duration: Duration) -> Self {
        Self {
            text: text.into(),
            expires_at: Some(Instant::now() + duration),
        }
    }

    #[must_use]
    pub fn text(&self) -> &str {
        &self.text
    }

    #[must_use]
    pub fn is_expired(&self) -> bool {
        self.expires_at
            .is_some_and(|deadline| Instant::now() >= deadline)
    }
}

// ─── Helpers ────────────────────────────────────────────────────────────────

#[must_use]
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

#[must_use]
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
