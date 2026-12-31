//! Dynamic applications.
//!
//! | Module | Responsibility |
//! | --- | --- |
//! | [`record`] | Whether an application was activated, and what was approved |
//! | [`activate`] | Previewing, approving, resuming and cancelling, and settings |
//! | [`install`] | Installing, updating and downgrading from a package |
//! | [`switch`] | Replacing what runs, and undoing that after a failure or a crash |
//! | [`removal`] | Removing the application, and deleting data it left behind |
//! | [`site_folder`] | What is in `site/`, and moving code in and out |
//! | [`runtime`] | Running its handler in a sandbox |
//! | [`requests`] | One visitor request from its route to the answer |
//! | [`database`], [`files`], [`sessions`], [`jobs`] | What the handler can use |
//! | [`limits`] | What the operator lets it consume |
//!
//! Without an activated application only [`record`] is ever used.

pub mod activate;
pub mod data;
pub mod database;
pub mod files;
pub mod forms;
pub mod install;
pub mod jobs;
pub mod limits;
pub mod record;
pub mod removal;
pub mod requests;
pub mod runtime;
pub mod sessions;
pub mod site_folder;
pub mod switch;
pub mod updates;
pub mod views;

use std::{
    path::Path,
    sync::{Arc, Mutex, PoisonError, RwLock},
    time::Duration,
};

use rusthost_package::{
    app::AppFolder,
    manifest::app::{AppCapability, AppManifest},
};
use tokio::sync::{Semaphore, watch};
use tokio_util::{sync::CancellationToken, task::TaskTracker};

use crate::{
    config::package::Effective,
    logging::PluginLog,
    plugins::{
        engine::Engine,
        failure::{Result, code, refuse},
        plugin::{Plugin, lock},
        scheduler::AppShare,
    },
    site::SiteSnapshot,
    storage::layout,
};
use database::{Database, Link};
use files::FileStore;
use limits::AppLimit;
use record::Approved;
use runtime::{Budget, Program};

/// How long calls may take to end after they were cancelled.
const CANCEL_GRACE: Duration = runtime::CLEAN_UP.saturating_add(Duration::from_secs(2));

/// What the public listeners serve. Only `Static` serves the whole site
/// folder.
#[derive(Clone)]
pub enum Mode {
    Static,
    /// An application was asked for, and none is running.
    Closed,
    Active(Arc<App>),
}

pub type ModeWatch = watch::Receiver<Mode>;

/// What a handler needs beyond the files in `public/`.
struct Dynamic {
    program: Program,
    database: Database,
    files: Option<Arc<FileStore>>,
}

/// A running application.
pub struct App {
    pub approved: Approved,
    pub manifest: AppManifest,
    pub folder: AppFolder,
    /// Files below `public/`, replaced by a reload.
    site: RwLock<Arc<SiteSnapshot>>,
    required: RwLock<Vec<Arc<Plugin>>>,
    pub values: Effective<AppLimit>,
    pub plugins: Arc<Engine>,
    pub log: PluginLog,
    pub jobs: jobs::Jobs,
    pub passwords: sessions::Passwords,
    pub rates: sessions::RateLimits,
    requests: Arc<Semaphore>,
    dynamic: Option<Dynamic>,
    /// Ends every call, job and schedule.
    pub stopping: CancellationToken,
    pub tracker: TaskTracker,
    stopped: Mutex<bool>,
}

/// An application with the jobs that waited when it stopped.
pub type Started = (Arc<App>, Vec<(String, jobs::JobRequest)>);

/// Everything that [`App::start`] puts together.
pub struct Parts {
    pub approved: Approved,
    pub required: Vec<Arc<Plugin>>,
    pub folder: AppFolder,
    pub site: Arc<SiteSnapshot>,
    pub values: Effective<AppLimit>,
    pub plugins: Arc<Engine>,
    /// The compiled handler and its open database.
    pub handler: Option<(Program, Link)>,
}

impl App {
    /// Open the services of a checked application. Blocking.
    pub fn start(parts: Parts, data: &Path) -> Result<Started> {
        let Parts {
            approved,
            required,
            folder,
            site,
            values,
            plugins,
            handler,
        } = parts;
        let mut waiting = Vec::new();
        let dynamic = match handler {
            None => None,
            Some((program, mut link)) => {
                let files = if approved.capabilities.contains(&AppCapability::Files) {
                    let max = values.limit(AppLimit::MaxFileStorage);
                    Some(FileStore::open(data, &link, max)?)
                } else {
                    None
                };
                waiting = jobs::recover(&mut link)?;
                Some(Dynamic {
                    program,
                    database: Database::start(data, link)?,
                    files,
                })
            }
        };
        let at_once = values.limit(AppLimit::MaxConcurrentRequests);
        let at_once = usize::try_from(at_once).unwrap_or(usize::MAX);
        let log = layout::app_log(&plugins.environment.data_dir);
        let app = Self {
            manifest: folder.manifest.clone(),
            requests: Arc::new(Semaphore::new(at_once.clamp(1, Semaphore::MAX_PERMITS))),
            log: PluginLog::open(&log),
            approved,
            folder,
            site: RwLock::new(site),
            required: RwLock::new(required),
            values,
            plugins,
            jobs: jobs::Jobs::default(),
            passwords: sessions::Passwords::default(),
            rates: sessions::RateLimits::default(),
            dynamic,
            stopping: CancellationToken::new(),
            tracker: TaskTracker::new(),
            stopped: Mutex::new(false),
        };
        Ok((Arc::new(app), waiting))
    }

    /// Start background work: what was waiting, and the schedule.
    pub fn run(self: &Arc<Self>, waiting: Vec<(String, jobs::JobRequest)>) {
        self.plugins.scheduler.open_app(AppShare {
            active: self.values.limit(AppLimit::MaxActiveJobs),
            queued: self.values.limit(AppLimit::MaxQueuedJobs),
        });
        for (id, request) in waiting {
            self.resume_job(id, request);
        }
        if self.need(AppCapability::Tasks).is_err() {
            return;
        }
        for task in &self.manifest.tasks {
            if let Some(every) = task.every {
                let every = Duration::from_millis(every);
                self.tracker
                    .spawn(Arc::clone(self).keep_schedule(task.name.clone(), every));
            }
        }
    }

    pub fn site(&self) -> Arc<SiteSnapshot> {
        Arc::clone(&self.site.read().unwrap_or_else(PoisonError::into_inner))
    }

    pub fn set_site(&self, site: Arc<SiteSnapshot>, required: Vec<Arc<Plugin>>) {
        *self.site.write().unwrap_or_else(PoisonError::into_inner) = site;
        *self
            .required
            .write()
            .unwrap_or_else(PoisonError::into_inner) = required;
    }

    /// Fail closed while a required plugin is stopped or being replaced.
    pub(crate) fn check_required(&self) -> Result<()> {
        let missing = self
            .required
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .iter()
            .find(|plugin| !plugin.available())
            .map(|plugin| plugin.id.clone());
        if let Some(id) = missing {
            return Err(refuse(
                code::UNAVAILABLE,
                format!("required plugin {id} is unavailable"),
            ));
        }
        Ok(())
    }

    /// Whether the operator approved a capability.
    pub fn need(&self, capability: AppCapability) -> Result<()> {
        if self.approved.capabilities.contains(&capability) {
            return Ok(());
        }
        Err(refuse(
            code::NOT_APPROVED,
            format!("the operator did not approve {capability} for this application"),
        ))
    }

    fn dynamic(&self) -> Result<&Dynamic> {
        self.dynamic
            .as_ref()
            .ok_or_else(|| refuse(code::UNAVAILABLE, "the application has no handler"))
    }

    pub fn database(&self) -> Result<&Database> {
        self.dynamic().map(|dynamic| &dynamic.database)
    }

    pub fn files(&self) -> Result<&Arc<FileStore>> {
        self.need(AppCapability::Files)?;
        self.dynamic()?
            .files
            .as_ref()
            .ok_or_else(|| refuse(code::UNAVAILABLE, "the file store is not open"))
    }

    pub fn budget(&self) -> Budget {
        budget(&self.values)
    }

    /// Finish or cancel everything within about `patience`, and close the
    /// database. Requests have to be refused already.
    pub async fn stop(self: &Arc<Self>, patience: Duration) -> bool {
        let was_stopped = std::mem::replace(&mut *lock(&self.stopped), true);
        if was_stopped {
            return false;
        }
        // Visitors that are being served get their answer.
        let all = u32::try_from(self.values.limit(AppLimit::MaxConcurrentRequests));
        let drained = self.requests.acquire_many(all.unwrap_or(u32::MAX));
        let _ = tokio::time::timeout(patience, drained).await;
        self.requests.close();
        // First, so that a waiting job learns of the stop, and not that it was
        // refused: it starts again next time.
        self.stopping.cancel();
        self.plugins.scheduler.close_app();
        self.tracker.close();
        let drained = tokio::time::timeout(CANCEL_GRACE, self.tracker.wait())
            .await
            .is_ok();
        if !drained {
            log::error!("Some work of the application did not stop in time");
        }
        let app = Arc::clone(self);
        let closed = tokio::task::spawn_blocking(move || {
            app.dynamic
                .as_ref()
                .is_none_or(|dynamic| dynamic.database.close())
        });
        if !matches!(closed.await, Ok(true)) {
            log::error!("The database of the application was not closed cleanly");
            return false;
        }
        drained
    }
}

pub fn budget(values: &Effective<AppLimit>) -> Budget {
    Budget {
        handler_time: Duration::from_millis(values.limit(AppLimit::HandlerTime)),
        total_time: Duration::from_millis(values.limit(AppLimit::RequestTimeout)),
        memory: usize::try_from(values.limit(AppLimit::HandlerMemory)).unwrap_or(usize::MAX),
    }
}
