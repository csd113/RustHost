//! What the operator lets an application consume.

use rusthost_package::{
    app::AppFolder,
    manifest::{Limit, Unit},
    schema::Schema,
};

use crate::host::config::package::{Configurable, LimitName};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum AppLimit {
    HandlerTime,
    RequestTimeout,
    HandlerMemory,
    MaxConcurrentRequests,
    MaxUpload,
    MaxFileStorage,
    MaxDatabase,
    MaxQueuedJobs,
    MaxActiveJobs,
}

impl AppLimit {
    /// Provisional until they are measured.
    pub const fn default(self) -> u64 {
        const MIB: u64 = 1024 * 1024;
        match self {
            Self::HandlerTime => 5_000,
            Self::RequestTimeout => 30_000,
            Self::HandlerMemory => 64 * MIB,
            Self::MaxConcurrentRequests => 32,
            Self::MaxUpload => 512 * MIB,
            Self::MaxFileStorage => 10 * 1024 * MIB,
            Self::MaxDatabase => 1024 * MIB,
            Self::MaxQueuedJobs => 50,
            Self::MaxActiveJobs => 4,
        }
    }
}

impl LimitName for AppLimit {
    const ALL: &'static [Self] = &[
        Self::HandlerTime,
        Self::RequestTimeout,
        Self::HandlerMemory,
        Self::MaxConcurrentRequests,
        Self::MaxUpload,
        Self::MaxFileStorage,
        Self::MaxDatabase,
        Self::MaxQueuedJobs,
        Self::MaxActiveJobs,
    ];

    fn name(self) -> &'static str {
        match self {
            Self::HandlerTime => "handler_time",
            Self::RequestTimeout => "request_timeout",
            Self::HandlerMemory => "handler_memory",
            Self::MaxConcurrentRequests => "max_concurrent_requests",
            Self::MaxUpload => "max_upload",
            Self::MaxFileStorage => "max_file_storage",
            Self::MaxDatabase => "max_database",
            Self::MaxQueuedJobs => "max_queued_jobs",
            Self::MaxActiveJobs => "max_active_jobs",
        }
    }

    fn description(self) -> &'static str {
        match self {
            Self::HandlerTime => "Time allowed in application code per request or task",
            Self::RequestTimeout => "Total time per request or task, excluding uploads",
            Self::HandlerMemory => "WebAssembly linear memory per request or task",
            Self::MaxConcurrentRequests => "Maximum simultaneous requests",
            Self::MaxUpload => "Maximum request body size. Individual routes can set a lower limit",
            Self::MaxFileStorage => "Maximum total size of stored files",
            Self::MaxDatabase => "Maximum database size",
            Self::MaxQueuedJobs => "Maximum number of queued jobs and tasks",
            Self::MaxActiveJobs => "Maximum number of jobs and tasks running at once",
        }
    }

    fn unit(self) -> Unit {
        match self {
            Self::HandlerTime | Self::RequestTimeout => Unit::Milliseconds,
            Self::HandlerMemory | Self::MaxUpload | Self::MaxFileStorage | Self::MaxDatabase => {
                Unit::Bytes
            }
            Self::MaxConcurrentRequests | Self::MaxQueuedJobs | Self::MaxActiveJobs => Unit::Count,
        }
    }
}

impl Configurable for AppFolder {
    type Limit = AppLimit;
    const KIND: &'static str = "application";

    fn title(&self) -> &str {
        &self.manifest.name
    }

    fn bounds(&self, limit: AppLimit) -> Limit {
        Limit {
            default: limit.default(),
            min: None,
            max: None,
        }
    }

    fn schema(&self) -> Option<&Schema> {
        self.settings.as_ref()
    }

    /// Saving a value reloads the application.
    fn read_at_start(&self, _limit: AppLimit) -> bool {
        false
    }
}
