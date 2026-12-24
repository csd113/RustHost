//! A prepared site generation, published once and selected afresh per request.

pub mod error_page;
pub mod favicon;
mod scan;

use std::{path::Path, sync::Arc};

use hyper::StatusCode;

use crate::{
    AppError, Result,
    config::{Config, SiteConfig},
    runtime::status::ActiveSite,
    storage::layout,
};

pub use error_page::CustomErrorPage;
pub use favicon::FaviconConfig;

/// Immutable routing state shared by HTTP, HTTPS and Tor ingress.
///
/// Configuration itself remains restart-only. The underlying site files must
/// remain present for in-flight requests; this is not a filesystem snapshot.
#[derive(Debug)]
pub struct SiteSnapshot {
    pub canonical_root: Arc<Path>,
    pub favicon: Arc<FaviconConfig>,
    pub error_404_page: Option<Arc<CustomErrorPage>>,
    pub error_503_page: Option<Arc<CustomErrorPage>>,
    pub file_count: u32,
    pub total_bytes: u64,
}

impl SiteSnapshot {
    /// Prepare an entire generation without modifying the active site.
    /// Must run on a blocking thread when used from async code.
    ///
    /// # Errors
    /// Returns an error if the root, scan, or a configured error page cannot
    /// be loaded. Reload must retain the previous generation on any error.
    pub fn prepare(config: &Config, data_dir: &Path) -> Result<Arc<Self>> {
        let configured = layout::site_root(data_dir, config);
        let root = configured.canonicalize().map_err(|error| {
            AppError::ConfigLoad(format!(
                "site directory {} is unavailable: {error}",
                configured.display()
            ))
        })?;
        let (file_count, total_bytes) = scan::scan_site(&root).map_err(|error| {
            AppError::ConfigLoad(format!("cannot scan the site directory: {error}"))
        })?;
        let [error_404_page, error_503_page] =
            configured_error_pages(&config.site).map(|(setting, relative, status)| {
                relative
                    .map(|relative| {
                        error_page::load(&root, relative, status)
                            .map(Arc::new)
                            .map_err(|problem| {
                                AppError::ConfigLoad(format!(
                                    "[site] {setting} page {relative} cannot be used: {problem}"
                                ))
                            })
                    })
                    .transpose()
            });
        let canonical_root: Arc<Path> = root.into();
        Ok(Arc::new(Self {
            favicon: Arc::new(FaviconConfig {
                path: canonical_root.join(&config.site.favicon),
                site_root: Arc::clone(&canonical_root),
                enable_png: config.site.enable_png_favicon,
            }),
            canonical_root,
            error_404_page: error_404_page?,
            error_503_page: error_503_page?,
            file_count,
            total_bytes,
        }))
    }

    pub fn active(&self) -> ActiveSite {
        ActiveSite {
            root: Arc::clone(&self.canonical_root),
            file_count: self.file_count,
            total_bytes: self.total_bytes,
        }
    }
}

/// The two error-page settings with the status each page is served under.
pub const fn configured_error_pages(
    site: &SiteConfig,
) -> [(&'static str, Option<&str>, StatusCode); 2] {
    [
        (
            "error_404",
            match &site.error_404 {
                Some(path) => Some(path.as_str()),
                None => None,
            },
            StatusCode::NOT_FOUND,
        ),
        (
            "error_503",
            match &site.error_503 {
                Some(path) => Some(path.as_str()),
                None => None,
            },
            StatusCode::SERVICE_UNAVAILABLE,
        ),
    ]
}
