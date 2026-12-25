//! Actions that outlive a request: started once, then asked about.
//!
//! An action goes on if the browser goes away. What it answered is kept for a
//! while, so a page that comes back finds it.

use std::{
    collections::VecDeque,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

use serde::Serialize;
use serde_json::Value;
use tokio_util::sync::CancellationToken;

use crate::plugins::{
    failure::{CallError, NOT_FOUND, Result, code, refuse},
    plugin::lock,
};

const MAX_RUNNING: usize = 8;
const MAX_KEPT: usize = 32;
const MAX_AGE: Duration = Duration::from_mins(10);
/// Most actions end within this time and need no second request.
const PATIENCE: Duration = Duration::from_millis(900);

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
    title: &'static str,
    can_cancel: bool,
    started: Instant,
    progress: Mutex<Progress>,
    pub cancel: CancellationToken,
    finished: CancellationToken,
}

#[derive(Serialize)]
pub struct OperationState {
    id: u64,
    title: &'static str,
    can_cancel: bool,
    seconds: u64,
    is_finished: bool,
    phase: Option<String>,
    fraction: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    result: Option<Value>,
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

    pub fn finish(&self, outcome: Result<Value>) {
        lock(&self.progress).outcome = Some((Instant::now(), outcome));
        self.finished.cancel();
    }

    /// Wait a moment for the end.
    pub async fn settle(&self) {
        drop(tokio::time::timeout(PATIENCE, self.finished.cancelled()).await);
    }

    fn is_running(&self) -> bool {
        !self.finished.is_cancelled()
    }

    fn is_old(&self) -> bool {
        let finished = lock(&self.progress).outcome.as_ref().map(|(at, _)| *at);
        finished.is_some_and(|at| at.elapsed() > MAX_AGE)
    }

    pub fn state(&self, with_result: bool) -> OperationState {
        let progress = lock(&self.progress);
        let outcome = progress.outcome.as_ref().map(|(_, outcome)| outcome);
        OperationState {
            id: self.id,
            title: self.title,
            can_cancel: self.can_cancel,
            seconds: self.started.elapsed().as_secs(),
            is_finished: outcome.is_some(),
            phase: progress.phase.clone(),
            fraction: progress.fraction,
            result: outcome
                .and_then(|outcome| outcome.as_ref().ok())
                .filter(|_| with_result)
                .cloned(),
            error: outcome.and_then(|outcome| outcome.as_ref().err()).cloned(),
        }
    }
}

impl Operations {
    pub fn start(&self, title: &'static str, can_cancel: bool) -> Result<Arc<Operation>> {
        let mut known = lock(&self.0);
        let running = known.operations.iter().filter(|known| known.is_running());
        if running.count() >= MAX_RUNNING {
            return Err(refuse(
                code::LIMIT_EXCEEDED,
                "too many actions are running; wait until one has finished",
            ));
        }
        known.operations.retain(|known| !known.is_old());
        while known.operations.len() >= MAX_KEPT {
            let Some(oldest) = known
                .operations
                .iter()
                .position(|known| !known.is_running())
            else {
                break;
            };
            known.operations.remove(oldest);
        }
        known.last_id = known.last_id.wrapping_add(1);
        let operation = Arc::new(Operation {
            id: known.last_id,
            title,
            can_cancel,
            started: Instant::now(),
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
            .ok_or_else(|| refuse(NOT_FOUND, "this action is not known any more"))
    }

    /// Those that have not finished.
    pub fn running(&self) -> Vec<OperationState> {
        let known = lock(&self.0);
        known
            .operations
            .iter()
            .filter(|operation| operation.is_running())
            .map(|operation| operation.state(false))
            .collect()
    }
}
