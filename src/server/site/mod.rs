//! A prepared site generation, published once and selected afresh per request.

pub mod error_page;
pub mod favicon;
mod scan;

use std::{path::Path, sync::Arc};

use hyper::StatusCode;
use rusthost_package::manifest::app::Public;

use crate::{
    AppError, Result,
    host::{
        config::{Config, SiteConfig},
        runtime::status::ActiveSite,
    },
    platform::storage::layout,
};

pub use error_page::CustomErrorPage;
pub use favicon::FaviconConfig;

/// The caller has resolved both paths. Application packages at the site
/// root are private drops, even when selected indirectly as a fallback or
/// through an alias. Packages elsewhere are ordinary downloads.
pub fn is_public_path(resolved: &Path, root: &Path) -> bool {
    resolved.starts_with(root)
        && !(resolved.parent() == Some(root)
            && resolved
                .file_name()
                .and_then(|name| name.to_str())
                .is_some_and(crate::app::lifecycle::site_folder::is_package))
}

#[derive(Debug)]
pub struct FileRouting {
    pub index_file: String,
    pub dir_listing: bool,
    pub expose_dotfiles: bool,
    pub spa_routing: bool,
}

impl From<&SiteConfig> for FileRouting {
    fn from(config: &SiteConfig) -> Self {
        Self {
            index_file: config.index_file.clone(),
            dir_listing: config.enable_directory_listing,
            expose_dotfiles: config.expose_dotfiles,
            spa_routing: config.spa_routing,
        }
    }
}

/// Immutable routing state shared by HTTP and HTTPS.
///
/// Configuration itself remains restart-only. The underlying site files must
/// remain present for in-flight requests; this is not a filesystem snapshot.
#[derive(Debug)]
pub struct SiteSnapshot {
    /// Only the standalone, loopback-only folder server is unmanaged.
    pub managed: bool,
    pub canonical_root: Arc<Path>,
    pub routing: FileRouting,
    /// The application was activated without a public directory. A directory
    /// that disappears from an existing generation is still a failure.
    pub handler_only: bool,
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
    pub fn prepare(config: &Config, data_dir: &Path, settings: Option<&Path>) -> Result<Arc<Self>> {
        let root = match settings {
            Some(path) => crate::platform::storage::managed::site(data_dir, config, path)?,
            None => layout::site_root(data_dir, config).canonicalize()?,
        };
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
            managed: settings.is_some(),
            routing: FileRouting::from(&config.site),
            handler_only: false,
            favicon: Arc::new(FaviconConfig {
                path: canonical_root.join(&config.site.favicon),
                site_root: Arc::clone(&canonical_root),
            }),
            canonical_root,
            error_404_page: error_404_page?,
            error_503_page: error_503_page?,
            file_count,
            total_bytes,
        }))
    }

    /// The files below `public/` of an application. Blocking.
    ///
    /// # Errors
    /// Like [`Self::prepare`]. The folder itself may be missing.
    pub fn of_app(public: &Path, pages: &Public, favicon: &str) -> Result<Arc<Self>> {
        let has_files = public.try_exists()?;
        let root = if has_files {
            public.canonicalize()?
        } else {
            public.to_owned()
        };
        let (file_count, total_bytes) = if has_files {
            scan::scan_site(&root)?
        } else {
            (0, 0)
        };
        let load = |page: &String| {
            error_page::load(&root, page, StatusCode::NOT_FOUND)
                .map(Arc::new)
                .map_err(|problem| AppError::ConfigLoad(format!("public/{page}: {problem}")))
        };
        let error_404_page = pages.not_found.as_ref().map(load).transpose()?;
        let canonical_root: Arc<Path> = root.into();
        Ok(Arc::new(Self {
            managed: true,
            handler_only: !has_files,
            // The site's settings must never expose more than the app declares.
            routing: FileRouting {
                index_file: pages.index.clone(),
                dir_listing: false,
                expose_dotfiles: false,
                spa_routing: pages.spa,
            },
            favicon: Arc::new(FaviconConfig {
                path: canonical_root.join(favicon),
                site_root: Arc::clone(&canonical_root),
            }),
            canonical_root,
            error_404_page,
            error_503_page: None,
            file_count,
            total_bytes,
        }))
    }

    /// Stands in while an application is served and the folder as a whole is
    /// not usable. Nothing is served from it.
    pub fn unprepared(config: &Config, data_dir: &Path) -> Arc<Self> {
        let root: Arc<Path> = layout::site_root(data_dir, config).into();
        Arc::new(Self {
            managed: true,
            handler_only: false,
            routing: FileRouting::from(&config.site),
            favicon: Arc::new(FaviconConfig {
                path: root.join(&config.site.favicon),
                site_root: Arc::clone(&root),
            }),
            canonical_root: root,
            error_404_page: None,
            error_503_page: None,
            file_count: 0,
            total_bytes: 0,
        })
    }

    /// Only the readiness probe can use the application folder itself.
    pub fn readiness_root(&self) -> &Path {
        if self.handler_only {
            self.canonical_root.parent().unwrap_or(&self.canonical_root)
        } else {
            &self.canonical_root
        }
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
