//! Actions that outlive a request: started once, then asked about.
//!
//! An action goes on if the browser goes away. What it answered is kept for a
//! while, so a page that comes back finds it. Each kind of action has places of
//! its own, so that long ones never keep the operator from looking or stopping.

use std::{
    collections::VecDeque,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

use serde::Serialize;
use serde_json::Value;
use tokio_util::sync::CancellationToken;

use crate::plugins::{
    failure::{CONFLICT, CallError, NOT_FOUND, Result, code, refuse},
    plugin::lock,
};

const MAX_AGE: Duration = Duration::from_mins(10);
/// Most actions end within this time and need no second request.
const PATIENCE: Duration = Duration::from_millis(900);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum Lane {
    /// Looks, and changes nothing. The page repeats some of these all the time.
    Read,
    /// Stops something, or throws something away that was not used.
    Control,
    /// Lasts as long as the job of a plugin.
    Job,
    Change,
}

impl Lane {
    const fn max_running(self) -> usize {
        match self {
            Self::Control => 4,
            Self::Read | Self::Job | Self::Change => 8,
        }
    }

    /// Running ones included.
    const fn max_kept(self) -> usize {
        match self {
            Self::Control => 4,
            Self::Read | Self::Job => 16,
            Self::Change => 32,
        }
    }

    /// Whether the operator wants to know later how it ended.
    const fn is_lasting(self) -> bool {
        matches!(self, Self::Job | Self::Change)
    }
}

/// What an operation is, for as long as it is known.
#[derive(Debug, Clone)]
pub struct About {
    pub title: &'static str,
    /// Its plugin, job or other object.
    pub subject: Option<String>,
    pub lane: Lane,
    /// It can be stopped without having changed anything.
    pub can_cancel: bool,
}

impl About {
    pub const fn new(title: &'static str, lane: Lane) -> Self {
        Self {
            title,
            subject: None,
            lane,
            can_cancel: false,
        }
    }

    pub fn of(mut self, subject: &impl ToString) -> Self {
        self.subject = Some(subject.to_string());
        self
    }

    pub const fn cancellable(mut self) -> Self {
        self.can_cancel = true;
        self
    }
}

#[derive(Default)]
struct Progress {
    /// What it is doing, in words of the manager.
    phase: Option<String>,
    /// Only if it was measured.
    fraction: Option<f64>,
    outcome: Option<(Instant, Result<Value>)>,
}

pub struct Operation {
    id: u64,
    about: About,
    progress: Mutex<Progress>,
    pub cancel: CancellationToken,
    finished: CancellationToken,
}

/// Everything but the result.
#[derive(Serialize)]
pub struct OperationState {
    id: u64,
    title: &'static str,
    subject: Option<String>,
    lane: Lane,
    can_cancel: bool,
    is_finished: bool,
    phase: Option<String>,
    fraction: Option<f64>,
    error: Option<CallError>,
}

#[derive(Default)]
struct Known {
    last_id: u64,
    operations: VecDeque<Arc<Operation>>,
}

#[derive(Default)]
pub struct Operations(Mutex<Known>);

impl Operation {
    pub fn report(&self, phase: String, fraction: Option<f64>) {
        let mut progress = lock(&self.progress);
        progress.phase = Some(phase);
        progress.fraction = fraction;
    }

    pub fn request_cancel(&self) -> Result<()> {
        if !self.about.can_cancel || !self.is_running() {
            return Err(refuse(
                CONFLICT,
                "This operation can no longer be cancelled",
            ));
        }
        self.cancel.cancel();
        Ok(())
    }

    pub fn finish(&self, outcome: Result<Value>) {
        lock(&self.progress).outcome = Some((Instant::now(), outcome));
        self.finished.cancel();
    }

    /// Whether the operation finished within the initial response window.
    pub async fn settle(&self) -> bool {
        tokio::time::timeout(PATIENCE, self.finished.cancelled())
            .await
            .is_ok()
    }

    fn is_running(&self) -> bool {
        !self.finished.is_cancelled()
    }

    /// What it answered, if it has succeeded.
    pub fn result(&self) -> Option<Value> {
        let outcome = lock(&self.progress).outcome.clone();
        outcome?.1.ok()
    }

    fn is_old(&self) -> bool {
        let finished = lock(&self.progress).outcome.as_ref().map(|(at, _)| *at);
        finished.is_some_and(|at| at.elapsed() > MAX_AGE)
    }

    pub fn state(&self) -> OperationState {
        let progress = lock(&self.progress);
        let outcome = progress.outcome.as_ref().map(|(_, outcome)| outcome);
        OperationState {
            id: self.id,
            title: self.about.title,
            subject: self.about.subject.clone(),
            lane: self.about.lane,
            can_cancel: self.about.can_cancel,
            is_finished: outcome.is_some(),
            phase: progress.phase.clone(),
            fraction: progress.fraction,
            error: outcome.and_then(|outcome| outcome.as_ref().err()).cloned(),
        }
    }
}

impl Operations {
    /// # Errors
    /// Refuses an action if too many of its lane run, and to run a job again
    /// that is being run again.
    pub fn start(&self, about: About) -> Result<Arc<Operation>> {
        let mut known = lock(&self.0);
        let lane = about.lane;
        known.operations.retain(|known| !known.is_old());
        let is_running = |known: &&Arc<Operation>| known.about.lane == lane && known.is_running();
        let running = known.operations.iter().filter(is_running);
        if running.clone().count() >= lane.max_running() {
            return Err(refuse(
                code::LIMIT_EXCEEDED,
                "too many operations in progress. Wait for one to finish",
            ));
        }
        if lane == Lane::Job
            && let Some(subject) = &about.subject
            && running
                .map(|known| &known.about.subject)
                .any(|other| other.as_ref() == Some(subject))
        {
            return Err(refuse(
                CONFLICT,
                format!("an operation is already running for {subject}"),
            ));
        }
        while known.of(lane).count() >= lane.max_kept() {
            let oldest = known
                .operations
                .iter()
                .position(|known| known.about.lane == lane && !known.is_running());
            let Some(oldest) = oldest else {
                break;
            };
            known.operations.remove(oldest);
        }
        known.last_id = known.last_id.wrapping_add(1);
        let operation = Arc::new(Operation {
            id: known.last_id,
            about,
            progress: Mutex::default(),
            cancel: CancellationToken::new(),
            finished: CancellationToken::new(),
        });
        known.operations.push_back(Arc::clone(&operation));
        drop(known);
        Ok(operation)
    }

    pub fn find(&self, id: u64) -> Result<Arc<Operation>> {
        lock(&self.0)
            .operations
            .iter()
            .find(|operation| operation.id == id)
            .cloned()
            .ok_or_else(|| refuse(NOT_FOUND, "operation details are no longer available. Check the current status before trying again"))
    }

    /// Changes and jobs that run, or that ended a short time ago.
    pub fn lasting(&self) -> Vec<OperationState> {
        let known = lock(&self.0);
        known
            .operations
            .iter()
            .filter(|operation| operation.about.lane.is_lasting() && !operation.is_old())
            .map(|operation| operation.state())
            .collect()
    }
}

impl Known {
    fn of(&self, lane: Lane) -> impl Iterator<Item = &Arc<Operation>> {
        let operations = self.operations.iter();
        operations.filter(move |known| known.about.lane == lane)
    }
}

#[cfg(test)]
#[path = "../tests/unit/admin/operations.rs"]
mod tests;
