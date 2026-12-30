//! What a handler can use while it works on one call.

use std::{
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex, PoisonError,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};

use serde::de::DeserializeOwned;
use serde_json::Value;

use super::{nested::NestedCall, session::Session};
use crate::protocol::{
    CallError, Caller, FileRef, HostCall, PluginMessage, Progress, Settings, code,
};

/// An input file of a job.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Input {
    pub slot: String,
    /// Absolute path. The file must not be changed.
    pub path: PathBuf,
    pub media: String,
    pub size: u64,
}

pub struct Call {
    session: Arc<Session>,
    request: HostCall,
    values: Arc<Settings>,
    deadline: Option<Instant>,
    cancelled: Arc<AtomicBool>,
    outputs: Mutex<Vec<FileRef>>,
}

impl Call {
    /// The engine's resolved paths and instance mode, only for Backup.
    ///
    /// # Errors
    /// Refuses calls without a coordinated operator session.
    pub fn backup(&self) -> Result<&crate::protocol::BackupContext, CallError> {
        self.session
            .backup
            .as_ref()
            .filter(|_| self.caller().kind == "operator" && self.caller().id.is_none())
            .map(|(context, _lock)| context)
            .ok_or_else(|| CallError::new(code::NOT_APPROVED, "no operator Backup session"))
    }

    pub(super) fn new(
        session: Arc<Session>,
        request: HostCall,
        cancelled: Arc<AtomicBool>,
    ) -> Self {
        Self {
            values: session.values(),
            deadline: Instant::now().checked_add(Duration::from_millis(request.timeout_ms)),
            session,
            request,
            cancelled,
            outputs: Mutex::default(),
        }
    }

    /// Who started this work. Nested calls keep the original caller.
    #[must_use]
    pub const fn caller(&self) -> &Caller {
        &self.request.caller
    }

    /// The operator's settings as they were when the call started.
    ///
    /// # Errors
    /// Fails if `T` does not match the plugin's settings schema.
    pub fn settings<T: DeserializeOwned>(&self) -> Result<T, CallError> {
        serde_json::from_value(Value::Object(self.values.settings.clone()))
            .map_err(|error| CallError::new(code::INTERNAL, error.to_string()))
    }

    /// A secret the operator entered. Never put it in a message or a log.
    #[must_use]
    pub fn secret(&self, name: &str) -> Option<&str> {
        self.session.secret(name)
    }

    /// The plugin's own folder. Another process of the same plugin may be using
    /// it at the same time, so lock what you change.
    #[must_use]
    pub fn state_dir(&self) -> &Path {
        self.session.state_dir()
    }

    /// Threads this call may use. The plugin has to obey.
    #[must_use]
    pub fn worker_threads(&self) -> u64 {
        self.values.worker_threads()
    }

    /// Report the current step, with a fraction only if it was measured.
    pub fn progress(&self, stage: &str, fraction: Option<f64>) {
        // A lost connection ends the process; there is nothing to do here.
        let _ = self.session.send(&PluginMessage::Progress(Progress {
            call: self.request.id,
            stage: stage.to_owned(),
            fraction: fraction.map(|fraction| fraction.clamp(0.0, 1.0)),
        }));
    }

    /// Time left until the deadline.
    #[must_use]
    pub fn remaining(&self) -> Duration {
        self.deadline.map_or(Duration::MAX, |deadline| {
            deadline.saturating_duration_since(Instant::now())
        })
    }

    /// Whether the work is no longer wanted: cancelled, or past its deadline.
    #[must_use]
    pub fn is_cancelled(&self) -> bool {
        self.cancelled.load(Ordering::SeqCst) || self.remaining().is_zero()
    }

    /// Return early from a handler with `call.check_cancelled()?`.
    ///
    /// # Errors
    /// Returns the `cancelled` error once the work is no longer wanted.
    pub fn check_cancelled(&self) -> Result<(), CallError> {
        if self.is_cancelled() {
            return Err(CallError::new(code::CANCELLED, "the work was cancelled"));
        }
        Ok(())
    }

    /// The input files of a slot. A request has none.
    #[must_use]
    pub fn inputs(&self, slot: &str) -> Vec<Input> {
        let Some(job) = &self.request.job else {
            return Vec::new();
        };
        job.inputs
            .iter()
            .filter(|input| input.slot == slot)
            .map(|input| Input {
                slot: input.slot.clone(),
                path: Path::new(&job.dir).join(&input.path),
                media: input.media.clone(),
                size: input.size,
            })
            .collect()
    }

    /// The only input of a slot.
    ///
    /// # Errors
    /// Fails if there is no such file.
    pub fn input(&self, slot: &str) -> Result<Input, CallError> {
        self.inputs(slot).into_iter().next().ok_or_else(|| {
            CallError::new(
                code::INVALID_ARGUMENTS,
                format!("the input '{slot}' is missing"),
            )
        })
    }

    /// The folder of the running job.
    ///
    /// # Errors
    /// Fails for a request, which has no files.
    pub fn job_dir(&self) -> Result<&Path, CallError> {
        self.request
            .job
            .as_ref()
            .map(|job| Path::new(&job.dir))
            .ok_or_else(|| CallError::new(code::INTERNAL, "a request has no files"))
    }

    /// A folder for temporary files, deleted after the job.
    ///
    /// # Errors
    /// Fails for a request, which has no files.
    pub fn work_dir(&self) -> Result<PathBuf, CallError> {
        Ok(self.job_dir()?.join("work"))
    }

    /// Most bytes this job may write in total.
    #[must_use]
    pub fn max_output_bytes(&self) -> u64 {
        self.request
            .job
            .as_ref()
            .map_or(0, |job| job.max_output_bytes)
    }

    /// Announce an output file and return where to write it. It is delivered
    /// only if the handler succeeds.
    ///
    /// # Errors
    /// Fails for a request, or if `name` is not a plain file name.
    pub fn output(&self, slot: &str, name: &str, media: &str) -> Result<PathBuf, CallError> {
        if name.is_empty() || name.starts_with('.') || name.contains(['/', '\\']) {
            return Err(CallError::new(
                code::INTERNAL,
                "an output needs a plain file name",
            ));
        }
        let relative = format!("out/{name}");
        let path = self.job_dir()?.join(&relative);
        self.outputs
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(FileRef {
                slot: slot.to_owned(),
                path: relative,
                media: media.to_owned(),
            });
        Ok(path)
    }

    /// Call an operation of another plugin that the manifest declares.
    #[must_use]
    pub fn nested(&self, operation: &str) -> NestedCall<'_> {
        NestedCall::for_call(&self.session, self, operation)
    }

    pub(super) const fn id(&self) -> u64 {
        self.request.id
    }

    pub(super) fn into_outputs(self) -> Vec<FileRef> {
        self.outputs
            .into_inner()
            .unwrap_or_else(PoisonError::into_inner)
    }
}
