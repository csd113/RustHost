//! HTTP/1.1 connection and request handling.

mod connection;
mod file_response;
mod routes;
mod site_paths;

use std::{path::Path, sync::Arc};

use crate::{
    runtime::status::RuntimeState,
    site::{CustomErrorPage, SiteSnapshot},
};
pub use connection::handle;

/// Independent site and transport settings for a connection.
#[expect(
    clippy::struct_excessive_bools,
    reason = "Keep the public flags for independent site, TLS and keep-alive policies."
)]
#[derive(Clone, Copy, Debug)]
pub struct FeatureFlags {
    pub dir_listing: bool,
    pub expose_dotfiles: bool,
    pub spa_routing: bool,
    pub is_https: bool,
    pub keep_alive: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RequestIngress {
    Http,
    Https,
    Tor,
}

#[derive(Clone)]
pub struct HandlerConfig {
    pub peer_addr: std::net::SocketAddr,
    pub site_watch: tokio::sync::watch::Receiver<Arc<SiteSnapshot>>,
    pub index_file: Arc<str>,
    pub flags: FeatureFlags,
    pub state: RuntimeState,
    pub readiness: ReadinessConfig,
    pub csp: Arc<str>,
    pub redirects: Arc<Vec<crate::config::RedirectRule>>,
    pub trusted_proxies: Arc<Vec<std::net::IpAddr>>,
    pub ingress: RequestIngress,
}

#[derive(Clone)]
pub struct ReadinessConfig {
    pub data_dir: Arc<Path>,
    pub log_dir: Option<Arc<Path>>,
}

#[cfg(test)]
#[path = "../../../tests/unit/server/handler/responses.rs"]
mod response_tests;
