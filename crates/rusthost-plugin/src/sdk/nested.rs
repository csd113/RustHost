//! Calls to operations of other plugins, through the host.

use std::{
    path::Path,
    sync::mpsc::RecvTimeoutError,
    time::{Duration, Instant},
};

use serde::{Serialize, de::DeserializeOwned};
use serde_json::{Map, Value};

use super::{
    call::Call,
    session::{NestedEvent, Session},
};
use crate::protocol::{
    CallError, Cancel, FileRef, PluginCall, PluginMessage, Progress, Reply, code,
};

/// How often a waiting call looks whether its own caller has given up.
const CANCEL_POLL: Duration = Duration::from_millis(50);

/// The answer of a nested call.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NestedReply<R> {
    pub result: R,
    /// Paths relative to the caller's job folder, below `work/`.
    pub outputs: Vec<FileRef>,
}

type Listener<'a> = Box<dyn FnMut(&Progress) + 'a>;

/// One call, built step by step and sent with [`NestedCall::send`].
pub struct NestedCall<'a> {
    session: &'a Session,
    parent: Option<&'a Call>,
    operation: String,
    args: Result<Value, CallError>,
    timeout: Option<Duration>,
    inputs: Vec<FileRef>,
    on_progress: Option<Listener<'a>>,
}

impl<'a> NestedCall<'a> {
    pub(super) fn for_call(session: &'a Session, parent: &'a Call, operation: &str) -> Self {
        Self {
            parent: Some(parent),
            ..Self::background(session, operation)
        }
    }

    pub(super) fn background(session: &'a Session, operation: &str) -> Self {
        Self {
            session,
            parent: None,
            operation: operation.to_owned(),
            args: Ok(Value::Object(Map::new())),
            timeout: None,
            inputs: Vec::new(),
            on_progress: None,
        }
    }

    /// The arguments. Without this, an empty object is sent.
    #[must_use]
    pub fn args(mut self, args: &impl Serialize) -> Self {
        self.args = serde_json::to_value(args)
            .map_err(|error| CallError::new(code::INTERNAL, error.to_string()));
        self
    }

    /// Ask for less time than the caller has left. More is never granted.
    #[must_use]
    pub const fn timeout(mut self, timeout: Duration) -> Self {
        self.timeout = Some(timeout);
        self
    }

    /// Pass a file. `path` is relative to the job folder, for example
    /// `work/frame.png`.
    #[must_use]
    pub fn input(mut self, slot: &str, path: &str, media: &str) -> Self {
        self.inputs.push(FileRef {
            slot: slot.to_owned(),
            path: path.to_owned(),
            media: media.to_owned(),
        });
        self
    }

    /// Receive progress while waiting.
    #[must_use]
    pub fn on_progress(mut self, listener: impl FnMut(&Progress) + 'a) -> Self {
        self.on_progress = Some(Box::new(listener));
        self
    }

    /// Send the call and wait for its answer. If the caller itself is
    /// cancelled, the nested call is cancelled too.
    ///
    /// # Errors
    /// Returns the error of the called plugin or of the host.
    pub fn send<R: DeserializeOwned>(self) -> Result<NestedReply<R>, CallError> {
        let unavailable =
            |_error: std::io::Error| CallError::new(code::UNAVAILABLE, "RustHost is gone");
        let left = self.parent.map_or(Duration::MAX, Call::remaining);
        let timeout = self.timeout.unwrap_or(left).min(left);
        let args = self.args?;
        let started = Instant::now();
        let call = PluginCall {
            id: 0,
            operation: self.operation,
            args,
            timeout_ms: u64::try_from(timeout.as_millis()).unwrap_or(u64::MAX),
            parent: self.parent.map(Call::id),
            inputs: self.inputs,
        };
        let (id, events) = self.session.begin_nested(call).map_err(unavailable)?;
        let mut on_progress = self.on_progress;
        loop {
            let remaining = timeout.saturating_sub(started.elapsed());
            let cancelled = self
                .parent
                .map_or_else(|| self.session.is_stopping(), Call::is_cancelled);
            if cancelled || remaining.is_zero() {
                self.session
                    .send(&PluginMessage::Cancel(Cancel { call: id }))
                    .map_err(unavailable)?;
                return Err(if cancelled {
                    CallError::new(code::CANCELLED, "the work was cancelled")
                } else {
                    CallError::new(code::TIMED_OUT, "the nested call timed out")
                });
            }
            match events.recv_timeout(CANCEL_POLL.min(remaining)) {
                Ok(NestedEvent::Progress) => {
                    if let Some(progress) = self.session.take_progress(id)
                        && let Some(listener) = &mut on_progress
                    {
                        listener(&progress);
                    }
                }
                Ok(NestedEvent::Reply(reply)) => return finish(reply),
                Err(RecvTimeoutError::Timeout) => {}
                Err(RecvTimeoutError::Disconnected) => {
                    return Err(CallError::new(code::UNAVAILABLE, "RustHost is gone"));
                }
            }
        }
    }
}

fn finish<R: DeserializeOwned>(reply: Reply) -> Result<NestedReply<R>, CallError> {
    let (result, outputs) = reply
        .into_outcome()
        .unwrap_or_else(|| Err(CallError::new(code::INTERNAL, "the answer was incomplete")))?;
    Ok(NestedReply {
        result: serde_json::from_value(result)
            .map_err(|error| CallError::new(code::INTERNAL, error.to_string()))?,
        outputs,
    })
}

/// Join a reported path to the job folder it belongs to.
impl<R> NestedReply<R> {
    /// The absolute path of the only output in `slot`.
    #[must_use]
    pub fn output(&self, job_dir: &Path, slot: &str) -> Option<std::path::PathBuf> {
        self.outputs
            .iter()
            .find(|output| output.slot == slot)
            .map(|output| job_dir.join(&output.path))
    }
}
