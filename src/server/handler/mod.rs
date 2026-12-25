//! HTTP/1.1 connection and request handling.

mod application;
mod connection;
mod file_response;
mod routes;
mod site_paths;

use std::{path::Path, sync::Arc, time::Duration};

use crate::{
    app::ModeWatch,
    runtime::status::RuntimeState,
    site::{CustomErrorPage, SiteSnapshot},
};
pub use connection::handle;

/// Independent site and transport settings for a connection.
#[expect(
    clippy::struct_excessive_bools,
    reason = "Keep the public flags for independent site and TLS policies."
)]
#[derive(Clone, Copy, Debug)]
pub struct FeatureFlags {
    pub dir_listing: bool,
    pub expose_dotfiles: bool,
    pub spa_routing: bool,
    pub is_https: bool,
}

#[derive(Clone)]
pub struct HandlerConfig {
    pub site_watch: tokio::sync::watch::Receiver<Arc<SiteSnapshot>>,
    /// Whether the site folder, nothing or an application is served.
    pub mode: ModeWatch,
    pub index_file: Arc<str>,
    pub flags: FeatureFlags,
    pub state: RuntimeState,
    pub readiness: ReadinessConfig,
    pub csp: Arc<str>,
    pub redirects: Arc<Vec<crate::config::RedirectRule>>,
    /// How long a visitor may take nothing of a response.
    pub response_idle: Duration,
    /// Stands for the visitor's address on this connection.
    pub visitor: Arc<str>,
}

#[derive(Clone)]
pub struct ReadinessConfig {
    pub data_dir: Arc<Path>,
    pub log_dir: Option<Arc<Path>>,
}

#[cfg(test)]
#[path = "../../../tests/unit/server/handler/responses.rs"]
mod response_tests;
