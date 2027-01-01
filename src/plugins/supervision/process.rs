//! One running plugin process and its message connection.
//!
//! A task owns the child. Whatever ends the connection (exit, a broken
//! message, a full send queue or a request to stop) ends with the whole
//! process tree killed and every open call failed.

use std::{
    collections::HashMap,
    path::PathBuf,
    process::Stdio,
    sync::{
        Arc, Mutex, MutexGuard, OnceLock, PoisonError,
        atomic::{AtomicU64, Ordering},
    },
    time::Duration,
};

use futures::future::BoxFuture;
use process_wrap::tokio::{ChildWrapper, CommandWrap, KillOnDrop};
use rusthost_plugin::{
    framing,
    protocol::{
        BackupContext, BackupHello, Cancel, FileRef, Hello, HostCall, HostMessage, Identity, Ping,
        PluginCall, PluginMessage, Progress, Reply, Settings, Shutdown, Status,
    },
};
use serde_json::Value;
use tokio::{
    io::AsyncWriteExt as _,
    process::{ChildStdin, ChildStdout},
    sync::{mpsc, oneshot},
    task::JoinSet,
    time::{sleep, timeout},
};
use tokio_util::sync::CancellationToken;

use crate::platform::logging::PluginLog;
use crate::plugins::{
    calls::{
        dispatch::cancelled,
        tree::{CallContext, NestedGuard},
    },
    failure::{CallError, Result, code, failed, refuse},
    installation::install::{SpawnApproval, blocking},
    jobs::scheduler::Permit,
};

/// Provisional times.
const START_TIMEOUT: Duration = Duration::from_secs(10);
/// How long messages sent just before an exit may take to arrive.
const EXIT_DRAIN: Duration = Duration::from_millis(500);
/// Messages waiting for a plugin that does not read. Beyond this it is stuck.
const SEND_QUEUE: usize = 256;
const RECEIVE_QUEUE: usize = 32;
const MAX_STAGE_CHARS: usize = 200;

pub type Outcome = Result<(Value, Vec<FileRef>)>;
pub type ProgressSink = Arc<dyn Fn(String, Option<f64>) + Send + Sync>;

/// What a process may ask of the host.
pub trait HostSide: Send + Sync {
    /// Run a call to another plugin.
    fn nested(
        &self,
        parent: Option<(Arc<CallContext>, NestedGuard)>,
        call: PluginCall,
        cancel: CancellationToken,
        progress: ProgressSink,
    ) -> BoxFuture<'static, Outcome>;

    /// # Errors
    /// Says why the status is not acceptable, which ends the process.
    fn status(&self, status: Status) -> std::result::Result<(), String>;
}

pub struct Launch {
    pub backup: Option<BackupContext>,
    pub executable: PathBuf,
    pub hello: Hello,
    pub log: Arc<PluginLog>,
    pub host: Arc<dyn HostSide>,
}

/// A call the plugin is working on.
struct Active {
    context: Arc<CallContext>,
    progress: ProgressSink,
    reply: oneshot::Sender<Outcome>,
}

enum Open {
    Active(Active),
    /// A persistent worker can still be busy after cancellation. Keep its
    /// slots until reply or exit, without keeping the call context or files.
    Abandoned {
        _permit: Permit,
        _nested: Option<NestedGuard>,
    },
}

pub struct Process {
    pub pid: Option<u32>,
    /// Encoded messages.
    outgoing: mpsc::Sender<Vec<u8>>,
    next_id: AtomicU64,
    open: Mutex<HashMap<u64, Open>>,
    pings: Mutex<HashMap<u64, oneshot::Sender<()>>>,
    kill: CancellationToken,
    ended: CancellationToken,
    /// Why the host ended it, for the operator.
    failure: OnceLock<String>,
}

impl Process {
    /// Start the program and wait until it is ready.
    ///
    /// # Errors
    /// Fails if it cannot start or does not accept the protocol in time. It is
    /// then no longer running.
    pub(in crate::plugins) async fn start(
        launch: Launch,
        cancel: &CancellationToken,
        before_spawn: Option<Arc<SpawnApproval>>,
        before_greeting: impl FnOnce() -> Result<()>,
    ) -> Result<Arc<Self>> {
        let Launch {
            backup,
            executable,
            hello,
            log,
            host,
        } = launch;
        let state_dir = hello.state_dir.clone();
        let (protocols, plugin) = (hello.protocols.clone(), hello.plugin.clone());
        let coordinated = backup.is_some();
        let frame = greeting_frame(hello, backup)?;
        // A candidate can lose approval while the old service drains or
        // its launch image is copied. Keep the decision through spawn only.
        let verifying = before_spawn.is_some();
        let stopping = cancel.clone();
        let start = move || {
            let _approval = before_spawn
                .as_deref()
                .map(SpawnApproval::check)
                .transpose()?;
            if stopping.is_cancelled() {
                return Err(cancelled());
            }
            Ok(ChildTree {
                child: spawn(&executable, &state_dir)?,
                signalled: false,
            })
        };
        let mut tree = if verifying {
            blocking(start).await?
        } else {
            start()?
        };
        if let Err(error) = before_greeting() {
            tree.terminate().await;
            return Err(error);
        }
        let child = &mut tree.child;
        let pipes = (
            child.stdin().take(),
            child.stdout().take(),
            child.stderr().take(),
        );
        let (Some(mut stdin), Some(mut stdout), Some(stderr)) = pipes else {
            tree.terminate().await;
            return Err(refuse(code::INTERNAL, "the plugin has no pipes"));
        };
        tokio::spawn(async move { log.copy_from(stderr).await });
        let greeting = timeout(
            START_TIMEOUT,
            greet(
                &mut stdin,
                &mut stdout,
                &frame,
                &protocols,
                &plugin,
                coordinated,
            ),
        );
        let accepted = tokio::select! {
            biased;
            () = cancel.cancelled() => Err(cancelled()),
            result = greeting => result.unwrap_or_else(|_elapsed| {
                Err(refuse(code::TIMED_OUT, "the plugin did not become ready in time"))
            }),
        };
        if let Err(error) = accepted {
            tree.terminate().await;
            return Err(error);
        }
        let (outgoing, messages) = mpsc::channel(SEND_QUEUE);
        let process = Arc::new(Self {
            pid: child.id(),
            outgoing,
            next_id: AtomicU64::new(1),
            open: Mutex::default(),
            pings: Mutex::default(),
            kill: CancellationToken::new(),
            ended: CancellationToken::new(),
            failure: OnceLock::new(),
        });
        let (sender, received) = mpsc::channel(RECEIVE_QUEUE);
        let connection = Connection {
            process: Arc::clone(&process),
            host,
            nested: JoinSet::new(),
            nested_cancels: HashMap::new(),
            last_call: None,
        };
        tokio::spawn(write_messages(stdin, messages, process.ended.clone()));
        tokio::spawn(read_messages(stdout, sender));
        tokio::spawn(connection.run(tree, received));
        Ok(process)
    }

    fn open(&self) -> MutexGuard<'_, HashMap<u64, Open>> {
        self.open.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn send(&self, message: &HostMessage) {
        match framing::encode(message) {
            Ok(frame) => self.send_frame(frame),
            Err(error) => {
                log::warn!("A plugin could not be sent a message and is stopped: {error}");
                self.kill.cancel();
            }
        }
    }

    fn send_frame(&self, frame: Vec<u8>) {
        if let Err(mpsc::error::TrySendError::Full(_)) = self.outgoing.try_send(frame) {
            log::warn!("A plugin does not read its messages and is stopped");
            self.kill.cancel();
        }
    }

    fn reply(&self, id: u64, outcome: Outcome) {
        let frame = framing::encode(&HostMessage::Reply(Reply::new(id, outcome)));
        match frame {
            Ok(frame) => self.send_frame(frame),
            Err(_too_large) => {
                let error = refuse(code::LIMIT_EXCEEDED, "the result is larger than 1 MiB");
                self.send(&HostMessage::Reply(Reply::new(id, Err(error))));
            }
        }
    }

    /// Give the plugin some work. Returns the number of the call and its answer,
    /// which ends without a value if the process ends first.
    ///
    /// # Errors
    /// Fails if the arguments are too large for a message.
    pub fn call(
        &self,
        context: Arc<CallContext>,
        progress: ProgressSink,
        mut call: HostCall,
    ) -> Result<(u64, oneshot::Receiver<Outcome>)> {
        // Serialize ID allocation through enqueueing, even with concurrent callers.
        let mut open = self.open();
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        call.id = id;
        let frame = framing::encode(&HostMessage::Call(call)).map_err(|_too_large| {
            refuse(
                code::LIMIT_EXCEEDED,
                "the arguments are larger than 1 MiB; use files for large data",
            )
        })?;
        let (reply, answer) = oneshot::channel();
        open.insert(
            id,
            Open::Active(Active {
                context,
                progress,
                reply,
            }),
        );
        self.send_frame(frame);
        if self.ended.is_cancelled() {
            // It ended just before the call was registered.
            open.remove(&id);
        }
        drop(open);
        Ok((id, answer))
    }

    pub fn cancel(&self, id: u64) {
        self.send(&HostMessage::Cancel(Cancel { call: id }));
    }

    /// Stop waiting for a call that ignores its cancellation.
    pub fn abandon(&self, id: u64, permit: Permit, nested: Option<NestedGuard>) {
        if let Some(open) = self.open().get_mut(&id) {
            *open = Open::Abandoned {
                _permit: permit,
                _nested: nested,
            };
        }
    }

    pub fn update_settings(&self, settings: Settings) {
        self.send(&HostMessage::Settings(settings));
    }

    /// Whether the plugin still answers.
    pub async fn ping(&self, patience: Duration) -> bool {
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let (pong, answer) = oneshot::channel();
        {
            let mut pings = self.pings.lock().unwrap_or_else(PoisonError::into_inner);
            pings.retain(|_, sender| !sender.is_closed());
            pings.insert(id, pong);
        }
        self.send(&HostMessage::Ping(Ping { id }));
        matches!(timeout(patience, answer).await, Ok(Ok(())))
    }

    pub fn has_ended(&self) -> bool {
        self.ended.is_cancelled() || self.kill.is_cancelled()
    }

    /// Wait until the process and everything it started are gone.
    pub async fn ended(&self) {
        self.ended.cancelled().await;
    }

    /// Kill the process because it cannot do its work. The first reason counts.
    pub async fn fail(&self, reason: String) {
        drop(self.failure.set(reason));
        self.kill().await;
    }

    /// See [`Self::fail`].
    pub fn failure(&self) -> Option<&str> {
        self.failure.get().map(String::as_str)
    }

    pub async fn kill(&self) {
        self.kill.cancel();
        self.ended.cancelled().await;
    }

    /// Ask the plugin to finish, and kill it after `patience`.
    pub async fn stop(&self, patience: Duration) {
        self.send(&HostMessage::Shutdown(Shutdown {
            timeout_ms: u64::try_from(patience.as_millis()).unwrap_or(u64::MAX),
        }));
        if timeout(patience, self.ended.cancelled()).await.is_err() {
            self.kill().await;
        }
    }
}

pub(in crate::plugins) fn greeting_frame(
    hello: Hello,
    backup: Option<BackupContext>,
) -> Result<Vec<u8>> {
    let message = HostMessage::Hello(hello);
    let frame = if backup.is_some() {
        framing::encode(&BackupHello { message, backup })
    } else {
        framing::encode(&message)
    };
    frame.map_err(|_error| {
        refuse(
            crate::plugins::failure::SETTINGS_INVALID,
            "the combined plugin configuration exceeds the 1 MiB greeting limit",
        )
    })
}

fn spawn(executable: &std::path::Path, state_dir: &str) -> Result<Box<dyn ChildWrapper>> {
    let mut command = CommandWrap::with_new(executable, |command| {
        command
            .env_clear()
            .current_dir(state_dir)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        // Windows cannot load its own network and random libraries without it.
        #[cfg(windows)]
        if let Some(root) = std::env::var_os("SystemRoot") {
            command.env("SystemRoot", root);
        }
    });
    command.wrap(KillOnDrop);
    #[cfg(unix)]
    command.wrap(process_wrap::tokio::ProcessGroup::leader());
    #[cfg(windows)]
    command.wrap(process_wrap::tokio::JobObject);
    command
        .spawn()
        .map_err(failed("The plugin's program could not be started"))
}

async fn greet(
    stdin: &mut ChildStdin,
    stdout: &mut ChildStdout,
    frame: &[u8],
    protocols: &[u32],
    plugin: &Identity,
    coordinated: bool,
) -> Result<()> {
    let answer = match stdin.write_all(frame).await {
        Ok(()) if coordinated => {
            let ready: Option<rusthost_plugin::protocol::BackupReady> = framing::read_async(stdout)
                .await
                .map_err(failed("Invalid Backup greeting"))?;
            let Some(ready) = ready.filter(|ready| ready.backup_locked) else {
                return Err(refuse(
                    code::INCOMPATIBLE,
                    "Install a Backup build that supports coordinated calls",
                ));
            };
            Ok(Some(ready.message))
        }
        Ok(()) => framing::read_async(stdout).await,
        // It may have exited without reading.
        Err(_closed) => Ok(None),
    };
    match answer {
        Ok(Some(PluginMessage::Ready(ready)))
            if &ready.plugin == plugin && protocols.contains(&ready.protocol) =>
        {
            Ok(())
        }
        Ok(Some(PluginMessage::Ready(ready))) => Err(refuse(
            code::INCOMPATIBLE,
            format!(
                "the program says it is {} {} with protocol {}, unlike its manifest",
                ready.plugin.id, ready.plugin.version, ready.protocol
            ),
        )),
        Ok(None) => Err(refuse(
            code::INCOMPATIBLE,
            "the plugin ended before it was ready; its log may say why",
        )),
        Ok(Some(_)) => Err(refuse(
            code::PLUGIN_CRASHED,
            "the plugin sent another message before it was ready",
        )),
        Err(error) => Err(failed("The plugin broke the protocol")(error)),
    }
}

async fn write_messages(
    mut stdin: ChildStdin,
    mut frames: mpsc::Receiver<Vec<u8>>,
    ended: CancellationToken,
) {
    let write = async {
        while let Some(frame) = frames.recv().await {
            if stdin.write_all(&frame).await.is_err() || stdin.flush().await.is_err() {
                break;
            }
        }
        // Closing the pipe tells the plugin to finish.
        drop(stdin.shutdown().await);
    };
    tokio::select! {
        () = write => {}
        () = ended.cancelled() => {}
    }
}

/// Reading a message must not be interrupted, so this has a task of its own.
async fn read_messages(
    mut stdout: ChildStdout,
    messages: mpsc::Sender<std::io::Result<PluginMessage>>,
) {
    loop {
        let message = framing::read_async(&mut stdout).await.transpose();
        let Some(message) = message else {
            return;
        };
        let last = message.is_err();
        if messages.send(message).await.is_err() || last {
            return;
        }
    }
}

/// Tokio's kill-on-drop applies to the leader on Unix. Keep the group
/// protected as well, including when the caller of a nested start vanishes.
struct ChildTree {
    child: Box<dyn ChildWrapper>,
    signalled: bool,
}

impl ChildTree {
    fn kill(&mut self) {
        if !self.signalled {
            self.signalled = true;
            if let Err(error) = self.child.start_kill() {
                // A clean exit may already have emptied the group.
                log::debug!("Could not signal the plugin process group: {error}");
            }
        }
    }

    async fn terminate(mut self) {
        self.kill();
        if let Err(error) = self.child.wait().await {
            log::warn!("A plugin process could not be reaped: {error}");
        }
    }
}

impl Drop for ChildTree {
    fn drop(&mut self) {
        self.kill();
    }
}

struct Connection {
    process: Arc<Process>,
    host: Arc<dyn HostSide>,
    nested: JoinSet<u64>,
    /// Calls the plugin made, by its own numbers.
    nested_cancels: HashMap<u64, CancellationToken>,
    last_call: Option<u64>,
}

impl Connection {
    async fn run(
        mut self,
        mut tree: ChildTree,
        mut messages: mpsc::Receiver<std::io::Result<PluginMessage>>,
    ) {
        let kill = self.process.kill.clone();
        let mut exited = false;
        loop {
            tokio::select! {
                biased;
                () = kill.cancelled() => break,
                Some(finished) = self.nested.join_next() => {
                    if let Ok(id) = finished {
                        self.nested_cancels.remove(&id);
                    }
                }
                message = messages.recv() => match message {
                    Some(Ok(message)) => if let Err(problem) = self.receive(message) {
                        self.broke_protocol(&problem);
                        break;
                    },
                    Some(Err(error)) => {
                        self.broke_protocol(&error.to_string());
                        break;
                    }
                    None => break,
                },
                _ = tree.child.wait(), if !exited => {
                    // A helper may keep the pipe open after the program ended.
                    exited = true;
                    let kill = kill.clone();
                    tokio::spawn(async move {
                        sleep(EXIT_DRAIN).await;
                        kill.cancel();
                    });
                }
            }
        }
        // Refuse new work before the open calls are failed.
        kill.cancel();
        tree.terminate().await;
        for (_, open) in self.process.open().drain() {
            if let Open::Active(call) = open {
                drop(call.reply);
                call.context.cancel.cancel();
            }
        }
        self.process.ended.cancel();
        self.process.open().clear();
        // Calls to other plugins end by their own cancellation, which also
        // tells those plugins.
        for cancel in self.nested_cancels.values() {
            cancel.cancel();
        }
        self.nested.detach_all();
    }

    fn broke_protocol(&self, problem: &str) {
        let problem = clean(problem);
        log::warn!("A plugin broke the protocol and is stopped: {problem}");
        let reason = format!("it broke the protocol: {problem}");
        drop(self.process.failure.set(reason));
    }

    /// # Errors
    /// Describes a message that breaks the protocol.
    fn receive(&mut self, message: PluginMessage) -> Result<(), String> {
        match message {
            PluginMessage::Ready(_) => return Err("a second ready".to_owned()),
            PluginMessage::Reply(reply) => {
                let open = self
                    .process
                    .open()
                    .remove(&reply.call)
                    .ok_or("a reply to no call")?;
                let outcome = reply
                    .into_outcome()
                    .ok_or("a reply with an invalid outcome or outputs")?;
                if let Open::Active(call) = open {
                    if call.context.folder.is_none()
                        && outcome.as_ref().is_ok_and(|(_, files)| !files.is_empty())
                    {
                        return Err("a request cannot return output files".to_owned());
                    }
                    // The caller may have left in this moment.
                    drop(call.reply.send(outcome.map_err(|error| printable(&error))));
                    // End the children second so the caller sees the answer.
                    call.context.cancel.cancel();
                }
            }
            PluginMessage::Progress(progress) => {
                let sink = self
                    .process
                    .open()
                    .get(&progress.call)
                    .ok_or("progress for no call")
                    .map(|open| match open {
                        Open::Active(call) => Some(Arc::clone(&call.progress)),
                        Open::Abandoned {
                            _permit: _,
                            _nested: _,
                        } => None,
                    })?;
                if let Some(sink) = sink {
                    let measured = |fraction: &f64| (0.0..=1.0).contains(fraction);
                    sink(clean(&progress.stage), progress.fraction.filter(measured));
                }
            }
            PluginMessage::Call(call) => self.start_nested(call)?,
            PluginMessage::Cancel(cancel) => {
                // The call may have just ended.
                if let Some(token) = self.nested_cancels.get(&cancel.call) {
                    token.cancel();
                }
            }
            PluginMessage::Status(status) => self.host.status(status)?,
            PluginMessage::Pong(pong) => {
                let waiter = self
                    .process
                    .pings
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .remove(&pong.id);
                if let Some(waiter) = waiter {
                    let _ = waiter.send(());
                }
            }
        }
        Ok(())
    }

    fn start_nested(&mut self, call: PluginCall) -> Result<(), String> {
        let id = call.id;
        if self.last_call.is_some_and(|last| id <= last) {
            return Err("call numbers must increase".to_owned());
        }
        self.last_call = Some(id);
        let parent = match call.parent {
            Some(parent) => {
                let context = self
                    .process
                    .open()
                    .get(&parent)
                    .and_then(|open| match open {
                        Open::Active(active) if !active.context.cancel.is_cancelled() => {
                            Some(Arc::clone(&active.context))
                        }
                        _ => None,
                    });
                if context.is_none() {
                    // Its parent just ended, for example because it was cancelled.
                    let error = refuse(code::CANCELLED, "the parent call has ended");
                    self.process.reply(id, Err(error));
                    return Ok(());
                }
                context
            }
            None => None,
        };
        let cancel = parent.as_ref().map_or_else(
            || self.process.kill.child_token(),
            |parent| parent.cancel.child_token(),
        );
        let parent = match parent
            .map(|context| context.enter_nested().map(|guard| (context, guard)))
            .transpose()
        {
            Ok(parent) => parent,
            Err(error) => {
                self.process.reply(id, Err(error));
                return Ok(());
            }
        };
        self.nested_cancels.insert(id, cancel.clone());
        let process = Arc::clone(&self.process);
        let progress: ProgressSink = Arc::new(move |stage, fraction| {
            let frame = framing::encode(&HostMessage::Progress(Progress {
                call: id,
                stage,
                fraction,
            }));
            // Only the latest progress matters, so a full queue may drop some.
            if let Ok(frame) = frame {
                drop(process.outgoing.try_send(frame));
            }
        });
        let work = self.host.nested(parent, call, cancel, progress);
        let process = Arc::clone(&self.process);
        self.nested.spawn(async move {
            let outcome = work.await;
            process.reply(id, outcome);
            id
        });
        Ok(())
    }
}

/// Text from a plugin is shown on terminals, so it must not control them.
pub fn clean(text: &str) -> String {
    text.chars()
        .filter(|c| !c.is_control())
        .take(MAX_STAGE_CHARS)
        .collect()
}

fn printable(error: &CallError) -> CallError {
    CallError {
        code: clean(&error.code),
        message: clean(&error.message),
        retryable: error.retryable,
    }
}
