//! Running and recent first jobs, for the operator. Kept in memory only.

use std::{
    collections::VecDeque,
    path::PathBuf,
    sync::{Arc, Mutex},
    time::Instant,
};

use rusthost_package::id::OperationId;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use tokio_util::sync::CancellationToken;

use super::{
    failure::{CallError, NOT_FOUND, Result, code, refuse},
    plugin::lock,
    tree::Tree,
};

/// Finished jobs that stay in the list.
const MAX_FINISHED: usize = 100;

/// A file the operator gives to a job.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InputFile {
    pub slot: String,
    pub path: PathBuf,
    /// Derived from the file name if not given.
    #[serde(default)]
    pub media: Option<String>,
}

/// An operation called by the operator.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CallRequest {
    pub operation: OperationId,
    pub args: Value,
    #[serde(default)]
    pub inputs: Vec<InputFile>,
    /// Folder for the output files.
    #[serde(default)]
    pub out: Option<PathBuf>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum JobState {
    Queued,
    Running,
    Succeeded,
    Failed,
    Cancelled,
}

impl JobState {
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Queued => "queued",
            Self::Running => "running",
            Self::Succeeded => "succeeded",
            Self::Failed => "failed",
            Self::Cancelled => "cancelled",
        }
    }

    const fn is_finished(self) -> bool {
        !matches!(self, Self::Queued | Self::Running)
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct JobView {
    pub id: u64,
    pub operation: OperationId,
    pub state: JobState,
    pub stage: Option<String>,
    pub fraction: Option<f64>,
    pub error: Option<CallError>,
    /// Since it was requested, until it finished.
    pub seconds: u64,
    /// Calls to other plugins made on its behalf.
    pub nested_calls: u32,
}

struct Progress {
    state: JobState,
    stage: Option<String>,
    fraction: Option<f64>,
    error: Option<CallError>,
    finished: Option<Instant>,
    tree: Option<Arc<Tree>>,
}

pub struct Job {
    pub id: u64,
    pub request: CallRequest,
    pub cancel: CancellationToken,
    requested: Instant,
    progress: Mutex<Progress>,
}

impl Job {
    pub fn started(&self, tree: &Arc<Tree>) {
        let mut progress = lock(&self.progress);
        progress.state = JobState::Running;
        progress.tree = Some(Arc::clone(tree));
    }

    pub fn progress(&self, stage: String, fraction: Option<f64>) {
        let mut progress = lock(&self.progress);
        progress.stage = Some(stage);
        progress.fraction = fraction;
    }

    pub fn finished<T>(&self, outcome: &Result<T>) {
        let mut progress = lock(&self.progress);
        progress.state = match outcome {
            Ok(_) => JobState::Succeeded,
            Err(error) if error.code == code::CANCELLED => JobState::Cancelled,
            Err(_) => JobState::Failed,
        };
        progress.error = outcome.as_ref().err().cloned();
        progress.finished = Some(Instant::now());
    }

    fn view(&self) -> JobView {
        let progress = lock(&self.progress);
        let until = progress.finished.unwrap_or_else(Instant::now);
        JobView {
            id: self.id,
            operation: self.request.operation.clone(),
            state: progress.state,
            stage: progress.stage.clone(),
            fraction: progress.fraction,
            error: progress.error.clone(),
            seconds: until.saturating_duration_since(self.requested).as_secs(),
            nested_calls: progress.tree.as_ref().map_or(0, |tree| tree.nested_calls()),
        }
    }

    fn is_finished(&self) -> bool {
        lock(&self.progress).state.is_finished()
    }
}

#[derive(Default)]
struct List {
    next_id: u64,
    jobs: VecDeque<Arc<Job>>,
}

#[derive(Default)]
pub struct Jobs(Mutex<List>);

impl Jobs {
    pub fn add(&self, request: CallRequest) -> Arc<Job> {
        let mut list = lock(&self.0);
        list.next_id = list.next_id.saturating_add(1);
        let job = Arc::new(Job {
            id: list.next_id,
            request,
            cancel: CancellationToken::new(),
            requested: Instant::now(),
            progress: Mutex::new(Progress {
                state: JobState::Queued,
                stage: None,
                fraction: None,
                error: None,
                finished: None,
                tree: None,
            }),
        });
        list.jobs.push_back(Arc::clone(&job));
        let finished = list.jobs.iter().filter(|job| job.is_finished()).count();
        if finished > MAX_FINISHED
            && let Some(oldest) = list.jobs.iter().position(|job| job.is_finished())
        {
            list.jobs.remove(oldest);
        }
        drop(list);
        job
    }

    /// Newest first.
    pub fn views(&self) -> Vec<JobView> {
        let jobs: Vec<Arc<Job>> = lock(&self.0).jobs.iter().rev().cloned().collect();
        jobs.iter().map(|job| job.view()).collect()
    }

    fn find(&self, id: u64) -> Result<Arc<Job>> {
        lock(&self.0)
            .jobs
            .iter()
            .find(|job| job.id == id)
            .cloned()
            .ok_or_else(|| refuse(NOT_FOUND, format!("there is no job {id}")))
    }

    pub fn cancel(&self, id: u64) -> Result<()> {
        let job = self.find(id)?;
        if job.is_finished() {
            return Err(refuse(NOT_FOUND, format!("job {id} has already finished")));
        }
        job.cancel.cancel();
        Ok(())
    }

    pub fn cancel_all(&self) {
        for job in &lock(&self.0).jobs {
            job.cancel.cancel();
        }
    }

    /// What to call again.
    pub fn request(&self, id: u64) -> Result<CallRequest> {
        let job = self.find(id)?;
        if job.request.operation.plugin().as_str() == super::backup::ID {
            return Err(refuse(
                super::failure::CONFLICT,
                "Start a new Backup operation after reviewing its options",
            ));
        }
        if job.is_finished() {
            Ok(job.request.clone())
        } else {
            Err(refuse(
                super::failure::CONFLICT,
                format!("job {id} is still running"),
            ))
        }
    }
}
