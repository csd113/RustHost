//! Collects page reports in the background, one at a time.

use std::{path::PathBuf, sync::Arc};

use super::pages::Page;
use crate::{
    admin::access::Access,
    host::{
        config::Config,
        runtime::{single_flight::SingleFlight, status::RuntimeState},
    },
    management::diagnostics::{doctor, network, report::DoctorReport, site},
    server::listeners::ListenerContext,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReportRequest {
    Doctor,
    Network,
    Site,
    Settings,
}

impl ReportRequest {
    pub const fn for_page(page: Page) -> Option<Self> {
        match page {
            Page::Doctor => Some(Self::Doctor),
            Page::Network => Some(Self::Network),
            Page::Site => Some(Self::Site),
            Page::Settings => Some(Self::Settings),
            Page::Home
            | Page::Logs
            | Page::App
            | Page::Tor
            | Page::Plugins
            | Page::Admin
            | Page::Help => None,
        }
    }
}

pub enum Report {
    Doctor(DoctorReport),
    Network(network::NetworkReport),
    Site(site::SiteReport),
    Settings { favicon: String },
}

/// If several requests arrive while one runs, only the latest is kept: it
/// belongs to the page the operator is looking at now.
pub struct ReportJobs(SingleFlight<ReportRequest, Report>);

struct Sources {
    config: Arc<Config>,
    runtime: RuntimeState,
    data_dir: PathBuf,
    settings_path: Option<PathBuf>,
    /// Knows whether the administration page listens.
    admin: Option<Arc<Access>>,
}

impl ReportJobs {
    pub fn new(
        context: &ListenerContext,
        settings_path: Option<PathBuf>,
        admin: Option<Arc<Access>>,
    ) -> Self {
        let sources = Sources {
            config: Arc::clone(&context.config),
            runtime: context.state.clone(),
            data_dir: context.data_dir.clone(),
            settings_path,
            admin,
        };
        Self(SingleFlight::new(move |request| sources.collect(request)))
    }

    pub fn request(&mut self, request: ReportRequest) {
        self.0.request(request);
    }

    /// The next finished report, or `None` if collection failed. Cancel safe.
    pub async fn next(&mut self) -> Option<Report> {
        self.0
            .next()
            .await
            .inspect_err(|_lost| log::warn!("A console report could not be collected."))
            .ok()
    }
}

impl Sources {
    /// Blocking: scans directories and opens bounded local connections.
    fn collect(&self, request: ReportRequest) -> Report {
        let status = self.runtime.snapshot();
        let (config, data_dir) = (self.config.as_ref(), self.data_dir.as_path());
        match request {
            ReportRequest::Doctor => {
                let admin = self.admin.as_ref().map(|access| access.listener());
                Report::Doctor(doctor::run_live(
                    config,
                    doctor::Live {
                        status: &status,
                        admin: admin.as_ref(),
                    },
                    data_dir,
                    self.settings_path.as_deref(),
                ))
            }
            ReportRequest::Network => Report::Network(network::collect(config, &status, data_dir)),
            ReportRequest::Site => Report::Site(site::collect(config, &status, data_dir)),
            ReportRequest::Settings => Report::Settings {
                favicon: site::favicon_label(config, data_dir),
            },
        }
    }
}
