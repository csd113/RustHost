//! What each service is actually doing right now.
//!
//! Configuration says what was requested; this module records what happened.
//! An address appears only once its listener has bound.

use std::{
    fmt,
    net::SocketAddr,
    path::Path,
    sync::{Arc, PoisonError, RwLock, RwLockReadGuard, RwLockWriteGuard},
    time::Duration,
};

use super::{address, shutdown::ShutdownClass};

/// Purpose of a local listener.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ListenerRole {
    Http,
    Https,
    Redirect,
    TorIngress,
}

impl ListenerRole {
    pub const fn shutdown_class(self) -> ShutdownClass {
        match self {
            Self::Http | Self::Https | Self::Redirect => ShutdownClass::Clearnet,
            Self::TorIngress => ShutdownClass::Tor,
        }
    }

    pub const fn label(self) -> &'static str {
        match self {
            Self::Http => "HTTP",
            Self::Https => "HTTPS",
            Self::Redirect => "HTTP redirect",
            Self::TorIngress => "Tor ingress",
        }
    }
}

/// State of one local listener.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ListenerStatus {
    Inactive,
    Starting,
    Listening(SocketAddr),
    Draining,
    Stopped,
    Failed(String),
}

impl ListenerStatus {
    pub const fn bound_addr(&self) -> Option<SocketAddr> {
        if let Self::Listening(addr) = self {
            Some(*addr)
        } else {
            None
        }
    }
}

/// The certificate served by the HTTPS listener.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CertStatus {
    /// TLS is disabled or not yet prepared.
    Unknown,
    SelfSigned,
    Manual,
    Acme {
        domain: String,
    },
}

/// Issuance and renewal state, independent of the HTTPS listener.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AcmeStatus {
    Inactive,
    Starting,
    Available,
    Retrying(String),
    Failed(String),
    Stopped,
}

/// Lifecycle of the onion service. `Ready` means local forwarding has started,
/// not that the descriptor is reachable by every client.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TorPhase {
    Disabled,
    Starting,
    Ready,
    /// The incoming stream ended; active transfers are finishing.
    Reconnecting,
    RetryScheduled {
        attempt: u32,
        limit: u32,
        delay: Duration,
    },
    Draining,
    Stopped,
    /// Final for this process: Tor is not retried again until a restart.
    Failed(TorFailure),
}

/// Why the onion service stopped for good.
///
/// Deliberately carries no dependency error text, which may name relays,
/// addresses or private paths.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TorFailure {
    StorageUnavailable,
    StorageIsSymlink,
    BootstrapFailed,
    BootstrapTimedOut,
    ServiceSetup,
    RetriesExhausted,
    Internal,
}

impl TorFailure {
    /// What the operator can do about it.
    pub const fn action(self) -> &'static str {
        match self {
            Self::StorageUnavailable => {
                "Check that runtime/tor is a writable directory owned by this account, then restart RustHost."
            }
            Self::StorageIsSymlink => {
                "Use a data directory whose path contains no symlinks, then restart RustHost."
            }
            Self::BootstrapFailed | Self::BootstrapTimedOut | Self::RetriesExhausted => {
                "Restore network access to Tor, then restart RustHost with the same data directory to keep the onion address."
            }
            Self::ServiceSetup | Self::Internal => {
                "Run Doctor, then restart RustHost with the same data directory to keep the onion address."
            }
        }
    }
}

impl fmt::Display for TorFailure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::StorageUnavailable => "private Tor storage is unavailable",
            Self::StorageIsSymlink => "private Tor storage contains a symlink",
            Self::BootstrapFailed => "bootstrap failed",
            Self::BootstrapTimedOut => "bootstrap timed out",
            Self::ServiceSetup => "onion service setup failed",
            Self::RetriesExhausted => "reconnect attempts exhausted",
            Self::Internal => "Tor service stopped unexpectedly",
        })
    }
}

impl fmt::Display for TorPhase {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Disabled => f.write_str("disabled"),
            Self::Starting => f.write_str("starting (connecting to the Tor network)"),
            Self::Ready => f.write_str("forwarding locally"),
            Self::Reconnecting => f.write_str("reconnecting"),
            Self::RetryScheduled {
                attempt,
                limit,
                delay,
            } => write!(
                f,
                "reconnecting in {} s (attempt {attempt} of {limit})",
                delay.as_secs()
            ),
            Self::Draining => f.write_str("draining"),
            Self::Stopped => f.write_str("stopped"),
            Self::Failed(failure) => write!(f, "failed: {failure}"),
        }
    }
}

/// The site generation that requests are being served from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ActiveSite {
    pub root: Arc<Path>,
    pub file_count: u32,
    pub total_bytes: u64,
}

#[derive(Debug, Clone)]
pub struct RuntimeStatus {
    /// Every required local listener is bound. Tor bootstrap and certificate
    /// issuance are independent of this.
    pub ready: bool,
    /// Whether the plain HTTP listener serves files or redirects to HTTPS.
    pub http_role: ListenerRole,
    pub http: ListenerStatus,
    pub https: ListenerStatus,
    pub tor_ingress: ListenerStatus,
    pub certificate: CertStatus,
    pub acme: AcmeStatus,
    pub tor: TorPhase,
    /// Present only while Tor is forwarding.
    pub onion_address: Option<String>,
    pub site: Option<ActiveSite>,
}

impl RuntimeStatus {
    const fn new() -> Self {
        Self {
            ready: false,
            http_role: ListenerRole::Http,
            http: ListenerStatus::Inactive,
            https: ListenerStatus::Inactive,
            tor_ingress: ListenerStatus::Inactive,
            certificate: CertStatus::Unknown,
            acme: AcmeStatus::Inactive,
            tor: TorPhase::Disabled,
            onion_address: None,
            site: None,
        }
    }

    pub fn listener(&self, role: ListenerRole) -> &ListenerStatus {
        match role {
            ListenerRole::Http | ListenerRole::Redirect if role == self.http_role => &self.http,
            ListenerRole::Http | ListenerRole::Redirect => &ListenerStatus::Inactive,
            ListenerRole::Https => &self.https,
            ListenerRole::TorIngress => &self.tor_ingress,
        }
    }

    /// The address an operator can open on this machine.
    pub fn local_url(&self) -> Option<String> {
        self.http
            .bound_addr()
            .map(address::http_url)
            .or_else(|| self.https.bound_addr().map(address::https_url))
    }
}

/// Called once per distinct Tor phase, outside the status lock.
pub type TorObserver = Arc<dyn Fn(TorPhase) + Send + Sync>;

/// Shared handle through which services publish and readers take snapshots.
///
/// The lock covers field access only, never I/O or an await.
#[derive(Clone)]
pub struct RuntimeState {
    status: Arc<RwLock<RuntimeStatus>>,
    tor_observer: Option<TorObserver>,
}

impl RuntimeState {
    pub fn new(tor_observer: Option<TorObserver>) -> Self {
        Self {
            status: Arc::new(RwLock::new(RuntimeStatus::new())),
            tor_observer,
        }
    }

    pub fn read(&self) -> RwLockReadGuard<'_, RuntimeStatus> {
        self.status.read().unwrap_or_else(PoisonError::into_inner)
    }

    pub fn snapshot(&self) -> RuntimeStatus {
        self.read().clone()
    }

    fn write(&self) -> RwLockWriteGuard<'_, RuntimeStatus> {
        self.status.write().unwrap_or_else(PoisonError::into_inner)
    }

    pub fn set_listener(&self, role: ListenerRole, listener: ListenerStatus) {
        let mut status = self.write();
        if matches!(listener, ListenerStatus::Failed(_)) {
            status.ready = false;
        }
        match role {
            ListenerRole::Http | ListenerRole::Redirect => {
                status.http_role = role;
                status.http = listener;
            }
            ListenerRole::Https => status.https = listener,
            ListenerRole::TorIngress => status.tor_ingress = listener,
        }
    }

    pub fn set_ready(&self, ready: bool) {
        self.write().ready = ready;
    }

    /// Publish a Tor phase. The onion address lives only as long as `Ready`.
    pub fn set_tor(&self, phase: TorPhase, address: Option<String>) {
        let changed = {
            let mut status = self.write();
            status.onion_address = address.filter(|_| phase == TorPhase::Ready);
            std::mem::replace(&mut status.tor, phase) != phase
        };
        if changed && let Some(observer) = &self.tor_observer {
            observer(phase);
        }
    }

    pub fn set_acme(&self, acme: AcmeStatus) {
        self.write().acme = acme;
    }

    pub fn set_certificate(&self, certificate: CertStatus) {
        self.write().certificate = certificate;
    }

    pub fn set_site(&self, site: ActiveSite) {
        self.write().site = Some(site);
    }
}
