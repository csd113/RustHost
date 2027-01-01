//! What each service is actually doing right now.
//!
//! Configuration says what was requested; this module records what happened.
//! An address appears only once its listener has bound.

use std::{
    net::SocketAddr,
    path::Path,
    sync::{Arc, PoisonError, RwLock, RwLockReadGuard, RwLockWriteGuard},
    time::SystemTime,
};

use super::address;

/// Purpose of a local listener.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ListenerRole {
    Http,
    Https,
    Redirect,
}

impl ListenerRole {
    pub const fn label(self) -> &'static str {
        match self {
            Self::Http => "HTTP",
            Self::Https => "HTTPS",
            Self::Redirect => "HTTP redirect",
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
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CertStatus {
    /// TLS is disabled or not yet prepared.
    Unknown,
    SelfSigned,
    Manual,
}

/// Counts from the last bounded scan. Unreadable or unvisited subtrees
/// do not prevent serving the rest of the site.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SiteCounts {
    pub files: u32,
    pub bytes: u64,
    pub partial: bool,
}

impl std::fmt::Display for SiteCounts {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let note = if self.partial { " (partial)" } else { "" };
        let noun = if self.files == 1 { "file" } else { "files" };
        write!(
            f,
            "{} {noun}, {}{note}",
            self.files,
            super::metrics::format_bytes(self.bytes)
        )
    }
}

/// The site generation that requests are being served from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ActiveSite {
    pub root: Arc<Path>,
    pub counts: SiteCounts,
}

#[derive(Debug, Clone)]
pub struct RuntimeStatus {
    /// Every required local listener is bound.
    pub ready: bool,
    /// Whether the plain HTTP listener serves files or redirects to HTTPS.
    pub http_role: ListenerRole,
    pub http: ListenerStatus,
    pub https: ListenerStatus,
    pub certificate: CertStatus,
    /// When that certificate stops being valid, if it could be read.
    pub certificate_expires: Option<SystemTime>,
    pub site: Option<ActiveSite>,
}

impl Default for RuntimeStatus {
    /// Nothing has started.
    fn default() -> Self {
        Self {
            ready: false,
            http_role: ListenerRole::Http,
            http: ListenerStatus::Inactive,
            https: ListenerStatus::Inactive,
            certificate: CertStatus::Unknown,
            certificate_expires: None,
            site: None,
        }
    }
}

impl RuntimeStatus {
    pub fn listener(&self, role: ListenerRole) -> &ListenerStatus {
        match role {
            ListenerRole::Http | ListenerRole::Redirect if role == self.http_role => &self.http,
            ListenerRole::Http | ListenerRole::Redirect => &ListenerStatus::Inactive,
            ListenerRole::Https => &self.https,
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

/// Shared handle through which services publish and readers take snapshots.
///
/// The lock covers field access only, never I/O or an await.
#[derive(Clone, Default)]
pub struct RuntimeState {
    status: Arc<RwLock<RuntimeStatus>>,
}

impl RuntimeState {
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
        }
    }

    pub(crate) fn reset_hosting(&self) {
        *self.write() = RuntimeStatus::default();
    }

    pub fn set_ready(&self, ready: bool) {
        self.write().ready = ready;
    }

    pub fn set_certificate(&self, certificate: CertStatus, expires: Option<SystemTime>) {
        let mut status = self.write();
        status.certificate = certificate;
        status.certificate_expires = expires;
    }

    pub fn set_site(&self, site: ActiveSite) {
        self.write().site = Some(site);
    }
}
