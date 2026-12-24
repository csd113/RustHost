//! Collects page reports in the background, one at a time.

use std::{path::PathBuf, sync::Arc};

use super::pages::Page;
use crate::{
    config::Config,
    diagnostics::{doctor, network, report::DoctorReport, site, summary},
    runtime::{single_flight::SingleFlight, status::RuntimeState},
    server::listeners::ListenerContext,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReportRequest {
    Doctor,
    DeepDoctor,
    Diagnostics,
    Network,
    Site,
    Settings,
    SettingsDiagnostics,
}

impl ReportRequest {
    pub const fn for_page(page: Page) -> Option<Self> {
        match page {
            Page::Doctor => Some(Self::Doctor),
            Page::Diagnostics => Some(Self::Diagnostics),
            Page::Network => Some(Self::Network),
            Page::Site => Some(Self::Site),
            Page::Settings => Some(Self::Settings),
            Page::Home | Page::Logs | Page::Tor | Page::Help => None,
        }
    }
}

pub enum Report {
    Doctor(DoctorReport),
    Diagnostics(String),
    Network(network::NetworkReport),
    Site(site::SiteReport),
    Settings { favicon: String },
    SettingsDiagnostics(String),
}

/// If several requests arrive while one runs, only the latest is kept: it
/// belongs to the page the operator is looking at now.
pub struct ReportJobs(SingleFlight<ReportRequest, Report>);

struct Sources {
    config: Arc<Config>,
    runtime: RuntimeState,
    data_dir: PathBuf,
    settings_path: Option<PathBuf>,
}

impl ReportJobs {
    pub fn new(context: &ListenerContext, settings_path: Option<PathBuf>) -> Self {
        let sources = Sources {
            config: Arc::clone(&context.config),
            runtime: context.state.clone(),
            data_dir: context.data_dir.clone(),
            settings_path,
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
        let summary = || summary::collect(config, &status, data_dir, self.settings_path.as_deref());
        match request {
            ReportRequest::Doctor | ReportRequest::DeepDoctor => Report::Doctor(doctor::run_live(
                config,
                &status,
                data_dir,
                self.settings_path.as_deref(),
                request == ReportRequest::DeepDoctor,
            )),
            ReportRequest::Diagnostics => Report::Diagnostics(summary()),
            ReportRequest::Network => Report::Network(network::collect(config, &status, data_dir)),
            ReportRequest::Site => Report::Site(site::collect(config, &status, data_dir)),
            ReportRequest::Settings => Report::Settings {
                favicon: site::favicon_label(config, data_dir),
            },
            ReportRequest::SettingsDiagnostics => Report::SettingsDiagnostics(summary()),
        }
    }
}
