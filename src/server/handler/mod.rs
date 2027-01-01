//! HTTP/1.1 connection and request handling.

mod application;
mod connection;
mod file_response;
mod routes;
mod site_paths;

use std::{path::Path, sync::Arc, time::Duration};

use crate::{
    app::ModeWatch,
    host::runtime::status::RuntimeState,
    server::site::{CustomErrorPage, SiteSnapshot},
};
pub use connection::handle;

#[derive(Clone)]
pub struct HandlerConfig {
    pub site_watch: tokio::sync::watch::Receiver<Arc<SiteSnapshot>>,
    /// Whether the site folder, nothing or an application is served.
    pub mode: ModeWatch,
    pub is_https: bool,
    pub state: RuntimeState,
    pub readiness: ReadinessConfig,
    pub csp: &'static str,
    pub redirects: Arc<Vec<crate::host::config::RedirectRule>>,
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
#[path = "../../tests/unit/server/handler/responses.rs"]
mod response_tests;
