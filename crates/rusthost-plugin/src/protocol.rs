//! Messages between the host and a plugin process, protocol version 1.
//!
//! Readers ignore fields they do not know. The message types do not implement
//! `Debug`, because `hello` carries secrets.

use std::collections::BTreeMap;

use semver::Version;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

/// The only protocol version so far.
pub const PROTOCOL: u32 = 1;

/// Error codes shared by the host and all plugins. A plugin's own codes start
/// with its ID.
pub mod code {
    pub const INVALID_ARGUMENTS: &str = "invalid-arguments";
    pub const UNKNOWN_OPERATION: &str = "unknown-operation";
    pub const NOT_APPROVED: &str = "not-approved";
    pub const NOT_INSTALLED: &str = "not-installed";
    pub const DISABLED: &str = "disabled";
    pub const INCOMPATIBLE: &str = "incompatible";
    pub const UNAVAILABLE: &str = "unavailable";
    pub const QUEUE_FULL: &str = "queue-full";
    pub const LIMIT_EXCEEDED: &str = "limit-exceeded";
    pub const TIMED_OUT: &str = "timed-out";
    pub const CANCELLED: &str = "cancelled";
    pub const PLUGIN_CRASHED: &str = "plugin-crashed";
    pub const HOST_RESTARTED: &str = "host-restarted";
    pub const UNSUPPORTED_INPUT: &str = "unsupported-input";
    pub const INTERNAL: &str = "internal";
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Identity {
    pub id: String,
    pub version: Version,
}

/// Why a call failed. The message is shown to operators and applications, so
/// it must not contain paths, secrets or file contents.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, thiserror::Error)]
#[error("{message} ({code})")]
pub struct CallError {
    pub code: String,
    pub message: String,
    #[serde(default)]
    pub retryable: bool,
}

impl CallError {
    pub fn new(code: &str, message: impl Into<String>) -> Self {
        Self {
            code: code.to_owned(),
            message: message.into(),
            retryable: false,
        }
    }

    /// Trying the same call again later may succeed.
    pub fn retryable(code: &str, message: impl Into<String>) -> Self {
        Self {
            retryable: true,
            ..Self::new(code, message)
        }
    }
}

/// Where and how to open private streams.
#[derive(Clone, Serialize, Deserialize)]
pub struct StreamAccess {
    /// Unix socket path or Windows pipe name.
    pub address: String,
    /// One token for each granted kind of stream.
    pub tokens: BTreeMap<String, String>,
}

#[derive(Clone, Serialize, Deserialize)]
pub struct Hello {
    pub protocols: Vec<u32>,
    pub plugin: Identity,
    pub state_dir: String,
    pub limits: Map<String, Value>,
    pub settings: Map<String, Value>,
    pub secrets: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub streams: Option<StreamAccess>,
}

/// Additional fields on the greeting of a dedicated operator Backup worker.
/// Keep the ordinary protocol and its Rust constructors unchanged.
#[derive(Serialize, Deserialize)]
pub struct BackupHello {
    #[serde(flatten)]
    pub message: HostMessage,
    pub backup: Option<BackupContext>,
}

/// A worker must acknowledge coordination on its own connection. A busy
/// lock alone might belong to another process.
#[derive(Serialize, Deserialize)]
pub struct BackupReady {
    #[serde(flatten)]
    pub message: PluginMessage,
    #[serde(default)]
    pub backup_locked: bool,
}

#[derive(Serialize, Deserialize)]
pub struct BackupContext {
    pub engine_version: String,
    pub data_dir: std::path::PathBuf,
    pub settings_path: std::path::PathBuf,
    pub site_root: std::path::PathBuf,
    pub stopped: bool,
}

impl BackupContext {
    /// Held by the worker from before Ready until its last handler exits.
    #[must_use]
    pub fn worker_lock(&self) -> std::path::PathBuf {
        self.data_dir.join("runtime/backup.lock")
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Ready {
    pub protocol: u32,
    pub plugin: Identity,
}

/// Who started the work: an application, another plugin or the operator.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Caller {
    pub kind: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
}

/// A file in a job folder. `path` is relative to that folder.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JobInput {
    pub slot: String,
    pub path: String,
    pub media: String,
    pub size: u64,
}

/// A file named by a plugin: an input of a nested call or an output.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileRef {
    pub slot: String,
    pub path: String,
    pub media: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Job {
    pub id: String,
    pub dir: String,
    pub max_output_bytes: u64,
    pub inputs: Vec<JobInput>,
}

/// A call from the host.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HostCall {
    pub id: u64,
    pub operation: String,
    pub caller: Caller,
    pub args: Value,
    pub timeout_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub job: Option<Job>,
}

/// A call from a plugin to another plugin, through the host.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PluginCall {
    pub id: u64,
    pub operation: String,
    pub args: Value,
    pub timeout_ms: u64,
    /// The host's call that this work belongs to.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent: Option<u64>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub inputs: Vec<FileRef>,
}

/// Ends a call: either `result` with optional `outputs`, or `error`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Reply {
    pub call: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub result: Option<Value>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub outputs: Vec<FileRef>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<CallError>,
}

impl Reply {
    #[must_use]
    pub fn new(call: u64, outcome: Result<(Value, Vec<FileRef>), CallError>) -> Self {
        match outcome {
            Ok((result, outputs)) => Self {
                call,
                result: Some(result),
                outputs,
                error: None,
            },
            Err(error) => Self {
                call,
                result: None,
                outputs: Vec::new(),
                error: Some(error),
            },
        }
    }

    /// `None` unless exactly one outcome is present and only success has outputs.
    #[must_use]
    pub fn into_outcome(self) -> Option<Result<(Value, Vec<FileRef>), CallError>> {
        match (self.result, self.error) {
            (Some(result), None) => Some(Ok((result, self.outputs))),
            (None, Some(error)) if self.outputs.is_empty() => Some(Err(error)),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Progress {
    pub call: u64,
    pub stage: String,
    /// From 0 to 1, and only if it was measured.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fraction: Option<f64>,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
pub struct Cancel {
    pub call: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ServiceState {
    Starting,
    Ready,
    Degraded,
    Failed,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Status {
    pub state: ServiceState,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    /// Matches the status schema of the plugin's service.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub data: Option<Value>,
}

/// Complete new tables, not only the changed values.
#[derive(Clone, Serialize, Deserialize)]
pub struct Settings {
    pub settings: Map<String, Value>,
    pub limits: Map<String, Value>,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
pub struct Ping {
    pub id: u64,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
pub struct Shutdown {
    pub timeout_ms: u64,
}

/// Sent by the host.
#[derive(Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "kebab-case")]
pub enum HostMessage {
    Hello(Hello),
    Call(HostCall),
    Reply(Reply),
    Progress(Progress),
    Cancel(Cancel),
    Settings(Settings),
    Ping(Ping),
    Shutdown(Shutdown),
}

/// Sent by a plugin.
#[derive(Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "kebab-case")]
pub enum PluginMessage {
    Ready(Ready),
    Call(PluginCall),
    Reply(Reply),
    Progress(Progress),
    Cancel(Cancel),
    Status(Status),
    Pong(Ping),
}

/// The first frame on a private stream.
#[derive(Serialize, Deserialize)]
pub struct StreamOpen {
    pub open: String,
    pub token: String,
}

/// The answer to [`StreamOpen`]. Raw bytes follow only after `ok`.
#[derive(Debug, Serialize, Deserialize)]
pub struct StreamOpened {
    pub ok: bool,
}
