//! The broker: checks a call, waits for a slot, runs it and checks the answer.
//!
//! It knows nothing about single operations. Everything it checks comes from
//! the manifest and schemas of the called plugin.

use std::{future::pending, path::PathBuf, sync::Arc, time::Duration};

use futures::{FutureExt as _, future::BoxFuture};
use rusthost_package::{
    id::OperationId,
    manifest::{CallerKind, HostCapability, LimitKey, Operation, OperationKind},
};
use rusthost_plugin::protocol::{Caller, FileRef, HostCall, Job as JobMessage, PluginCall, Status};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use tokio::{
    task::spawn_blocking,
    time::{Instant, sleep, sleep_until, timeout, timeout_at},
};
use tokio_util::{
    sync::CancellationToken,
    task::{TaskTracker, task_tracker::TaskTrackerToken},
};

use super::tree::{CallContext, NestedGuard, Tree};
use crate::plugins::{
    engine::{CANCEL_GRACE, Engine},
    failure::{CallError, Result, code, failed, refuse},
    integrations::backup,
    jobs::{
        execution::{CallRequest, Job},
        files::{JobFolder, Output, Source, check_slots, save_outputs},
        scheduler::{Permit, Slot, Waiting},
    },
    plugin::{Plugin, PluginState},
    supervision::process::{HostSide, Outcome, Process, ProgressSink},
};
use crate::{platform::storage::layout, server::mime};

/// Provisional times.
const MEASURE_INTERVAL: Duration = Duration::from_millis(500);
const SERVICE_PATIENCE: Duration = Duration::from_secs(15);
const PING_PATIENCE: Duration = Duration::from_secs(5);

/// What an operator gets back.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CallAnswer {
    pub result: Value,
    pub files: Vec<PathBuf>,
}

/// A checked call that has its slot.
pub(super) struct Work {
    pub(super) plugin: Arc<Plugin>,
    pub(super) operation: Operation,
    pub(super) args: Value,
    pub(super) sources: Vec<Source>,
    pub(super) permit: Permit,
    pub(super) progress: ProgressSink,
}

#[derive(Default)]
pub struct Finished {
    pub result: Value,
    pub outputs: Vec<Output>,
    /// Holds the outputs until they are taken.
    folder: Option<Arc<JobFolder>>,
    /// Delivery to the parent is still part of a nested call.
    _nested: Option<NestedGuard>,
}

/// The place of a call in its tree.
pub(super) struct Place {
    pub(super) tree: Arc<Tree>,
    pub(super) above: Vec<rusthost_package::id::PackageId>,
    pub(super) depth: u32,
    pub(super) nested: Option<NestedGuard>,
    /// Nested calls may shorten the deadline, including their queue time.
    pub(super) deadline: Instant,
    pub(super) cancel: CancellationToken,
}

const fn slot(kind: OperationKind) -> Slot {
    match kind {
        OperationKind::Job => Slot::Job,
        OperationKind::Request | OperationKind::Service => Slot::Request,
    }
}

fn time_limit(plugin: &Plugin, kind: OperationKind) -> Duration {
    let key = match slot(kind) {
        Slot::Job => LimitKey::JobTimeout,
        Slot::Request => LimitKey::RequestTimeout,
    };
    Duration::from_millis(plugin.values().limit(key))
}

pub(in crate::plugins) fn cancelled() -> CallError {
    refuse(code::CANCELLED, "the call was cancelled")
}

fn timed_out(plugin: &Plugin) -> CallError {
    refuse(
        code::TIMED_OUT,
        format!(
            "{} did not finish in time; its limits are in its settings",
            plugin.id
        ),
    )
}

/// Recheck after each wait, including process startup. The protocol counts
/// whole milliseconds, so a shorter remainder cannot fund another call.
fn remaining(plugin: &Plugin, deadline: Instant, cancel: &CancellationToken) -> Result<u64> {
    if cancel.is_cancelled() || plugin.stopping.is_cancelled() {
        return Err(cancelled());
    }
    let millis = deadline
        .saturating_duration_since(Instant::now())
        .as_millis();
    if millis == 0 {
        return Err(timed_out(plugin));
    }
    Ok(u64::try_from(millis).unwrap_or(u64::MAX))
}

pub(in crate::plugins) fn check_caller(operation: &Operation, caller: CallerKind) -> Result<()> {
    if operation.id.plugin().as_str() == backup::ID && caller != CallerKind::Operator {
        return Err(refuse(code::NOT_APPROVED, "Backup is operator-only"));
    }
    if operation.callers.contains(&caller) {
        return Ok(());
    }
    Err(refuse(
        code::NOT_APPROVED,
        format!("{} cannot be called by: {caller}", operation.id),
    ))
}

pub(super) fn check_inputs<'a>(
    operation: &Operation,
    given: impl Iterator<Item = (&'a str, &'a str)>,
) -> Result<()> {
    check_slots(&operation.inputs, given)
        .map_err(|problem| refuse(code::INVALID_ARGUMENTS, problem))
}

/// Run blocking file work on its own thread.
async fn on_disk<T: Send + 'static>(
    work: impl FnOnce() -> Result<T> + Send + 'static,
) -> Result<T> {
    spawn_blocking(work)
        .await
        .map_err(failed("Reading or writing job files failed"))?
}

impl Engine {
    pub(super) fn new_tree(
        &self,
        plugin: &Plugin,
        kind: OperationKind,
        caller: Caller,
    ) -> Arc<Tree> {
        let cleanup = (kind == OperationKind::Job && caller.kind == CallerKind::Operator.label())
            .then(TaskTracker::new);
        Tree::new(
            caller,
            time_limit(plugin, kind),
            plugin.values().limit(LimitKey::MaxJobOutput),
            self.environment.config.plugins.clone(),
            Arc::clone(&self.nested_open),
            cleanup,
        )
    }

    /// Run a call for the operator. A job may wait in the queue.
    pub async fn call(
        self: &Arc<Self>,
        request: CallRequest,
        progress: ProgressSink,
        cancel: CancellationToken,
    ) -> Result<CallAnswer> {
        let plugin = self.usable(request.operation.plugin())?;
        let operation = plugin.callable(request.operation.as_str(), &request.args)?;
        check_caller(&operation, CallerKind::Operator)?;
        let sources = operator_files(&request)?;
        check_inputs(
            &operation,
            sources
                .iter()
                .map(|source| (source.slot.as_str(), source.media.as_str())),
        )?;
        if !operation.outputs.is_empty() && request.out.is_none() {
            return Err(refuse(
                code::INVALID_ARGUMENTS,
                format!("{} writes files; choose a folder for them", operation.id),
            ));
        }
        if operation.kind == OperationKind::Request {
            let permit = self.scheduler.immediate(&plugin.id, Slot::Request)?;
            let work = Work {
                plugin,
                operation,
                args: request.args,
                sources,
                permit,
                progress,
            };
            return self.run_root(work, None, cancel).await;
        }
        let waiting = self.scheduler.root_job(&plugin.id)?;
        let out = request.out.clone();
        let args = request.args.clone();
        let job = self.jobs.add(request);
        let relay = {
            let job = Arc::clone(&job);
            Arc::new(move |stage: String, fraction| {
                job.progress(stage.clone(), fraction);
                progress(stage, fraction);
            })
        };
        let stop = job.cancel.clone();
        let running = async {
            let permit = tokio::select! {
                permit = waiting.permit() => permit?,
                () = cancel.cancelled() => return Err(cancelled()),
                () = stop.cancelled() => return Err(cancelled()),
            };
            let work = Work {
                plugin,
                operation,
                args,
                sources,
                permit,
                progress: relay,
            };
            let run = self.run_root(work, Some((&job, out)), stop.clone());
            let follow = async {
                cancel.cancelled().await;
                stop.cancel();
                pending::<()>().await;
            };
            tokio::select! {
                answer = run => answer,
                () = follow => Err(cancelled()),
            }
        };
        let answer = running.await;
        job.finished(&answer);
        answer
    }

    async fn run_root(
        self: &Arc<Self>,
        work: Work,
        job: Option<(&Arc<Job>, Option<PathBuf>)>,
        cancel: CancellationToken,
    ) -> Result<CallAnswer> {
        let caller = Caller {
            kind: CallerKind::Operator.label().to_owned(),
            id: None,
        };
        let tree = self.new_tree(&work.plugin, work.operation.kind, caller);
        let cleanup = tree.cleanup.clone();
        let out = job.and_then(|(job, out)| {
            job.started(&tree);
            out
        });
        let place = Place {
            deadline: tree.deadline,
            tree,
            above: Vec::new(),
            depth: 0,
            nested: None,
            cancel,
        };
        let answer = async {
            let finished = self.execute(work, place).await?;
            let files = match out {
                Some(out) if !finished.outputs.is_empty() => {
                    let outputs = finished.outputs;
                    on_disk(move || save_outputs(&outputs, &out)).await?
                }
                _ => Vec::new(),
            };
            Ok(CallAnswer {
                result: finished.result,
                files,
            })
        }
        .await;
        // Wait after the outputs and their last folder handle have been released.
        // The job list and CLI must agree on when cleanup has finished, even on failure.
        if let Some(cleanup) = cleanup {
            cleanup.close();
            cleanup.wait().await;
        }
        answer
    }

    /// Run a call of one plugin to another.
    async fn nested(
        self: Arc<Self>,
        from: Arc<Plugin>,
        parent: Option<(Arc<CallContext>, NestedGuard)>,
        call: PluginCall,
        cancel: CancellationToken,
        progress: ProgressSink,
    ) -> Outcome {
        let started = Instant::now();
        let id: OperationId = call
            .operation
            .parse()
            .map_err(|error| refuse(code::UNKNOWN_OPERATION, format!("{error}")))?;
        let need = from
            .package
            .manifest
            .plugins
            .iter()
            .find(|need| need.id == *id.plugin() && need.operations.contains(&id))
            .ok_or_else(|| {
                refuse(
                    code::NOT_APPROVED,
                    format!("{} did not declare that it calls {id}", from.id),
                )
            })?;
        if parent.is_none() && !from.is_persistent() {
            return Err(refuse(
                code::INVALID_ARGUMENTS,
                "a call must name the call it belongs to",
            ));
        }
        self.check_current(&from)?;
        let plugin = self.usable(id.plugin())?;
        self.check_dependency(&from, need, &plugin)?;
        let operation = plugin.callable(id.as_str(), &call.args)?;
        check_caller(&operation, CallerKind::Plugin)?;
        check_inputs(
            &operation,
            call.inputs
                .iter()
                .map(|input| (input.slot.as_str(), input.media.as_str())),
        )?;
        if let Some((parent, _)) = &parent {
            parent.check_child(&plugin.id, operation.kind)?;
        }
        let folder = parent
            .as_ref()
            .and_then(|(parent, _)| parent.folder.clone());
        let has_files = !operation.inputs.is_empty() || !operation.outputs.is_empty();
        if folder.is_none() && has_files {
            return Err(refuse(
                code::INVALID_ARGUMENTS,
                "a call can pass files only on behalf of a job",
            ));
        }
        let allowed =
            Duration::from_millis(call.timeout_ms).min(time_limit(&plugin, operation.kind));
        let own = started.checked_add(allowed).unwrap_or(started);
        let deadline = parent
            .as_ref()
            .map_or(own, |(parent, _)| own.min(parent.deadline));
        remaining(&plugin, deadline, &cancel)?;
        let sources = nested_sources(folder.as_ref(), call.inputs).await?;
        let (permit, place) = if let Some((parent, guard)) = parent {
            let waiting = self.scheduler.nested(&plugin.id, slot(operation.kind));
            let permit = wait_nested(waiting, &plugin, deadline, &cancel).await?;
            let place = Place {
                tree: Arc::clone(&parent.tree),
                above: parent.chain.clone(),
                depth: parent.depth.saturating_add(1),
                nested: Some(guard),
                deadline,
                cancel,
            };
            (permit, place)
        } else {
            let permit = self.scheduler.immediate(&plugin.id, slot(operation.kind))?;
            let caller = Caller {
                kind: CallerKind::Plugin.label().to_owned(),
                id: Some(from.id.to_string()),
            };
            let place = Place {
                tree: self.new_tree(&plugin, operation.kind, caller),
                above: vec![from.id.clone()],
                nested: None,
                depth: 0,
                deadline,
                cancel,
            };
            (permit, place)
        };
        self.check_current(&from)?;
        self.check_dependency(&from, need, &plugin)?;
        let work = Work {
            plugin,
            operation,
            args: call.args,
            sources,
            permit,
            progress,
        };
        let finished = self.execute(work, place).await?;
        let files = deliver(finished.outputs, finished.folder, folder).await?;
        Ok((finished.result, files))
    }

    /// Run a call that was checked and has its slot, and check its answer.
    pub(super) async fn execute(self: &Arc<Self>, work: Work, place: Place) -> Result<Finished> {
        let running = work.plugin.begin_call();
        self.check_current(&work.plugin)?;
        let plugin = Arc::clone(&work.plugin);
        let operation = work.operation.id.clone();
        let outcome = self.execute_counted(work, place).await;
        if plugin.is_component()
            && let Err(error) = &outcome
            && error.code != code::CANCELLED
        {
            plugin.record_failure(&format!("{operation}: {}", error.code), 0);
        }
        plugin.count_call(operation.as_str(), &outcome);
        drop(running);
        outcome
    }

    async fn execute_counted(self: &Arc<Self>, work: Work, mut place: Place) -> Result<Finished> {
        let Work {
            plugin,
            operation,
            args,
            mut sources,
            permit,
            progress,
        } = work;
        let deadline = place.deadline.min(place.tree.deadline);
        remaining(&plugin, deadline, &place.cancel)?;
        let (folder, job) = if operation.kind == OperationKind::Job {
            let root = layout::jobs(&self.environment.data_dir);
            let max_output_bytes = place.tree.output_left();
            let cleanup = place.tree.cleanup.as_ref().map(TaskTracker::token);
            let native_inputs = if plugin.is_component() {
                Vec::new()
            } else {
                std::mem::take(&mut sources)
            };
            let (folder, job) =
                on_disk(move || prepare_folder(&root, &native_inputs, max_output_bytes, cleanup))
                    .await?;
            (Some(folder), Some(job))
        } else {
            (None, None)
        };
        let mut chain = place.above;
        chain.push(plugin.id.clone());
        let context = Arc::new(CallContext {
            tree: place.tree,
            chain,
            depth: place.depth,
            kind: operation.kind,
            folder,
            deadline,
            cancel: place.cancel.child_token(),
        });
        let message = HostCall {
            id: 0,
            operation: operation.id.to_string(),
            caller: context.tree.caller.clone(),
            args,
            // Filled at dispatch, once the worker is ready.
            timeout_ms: 0,
            job,
        };
        let outcome = if plugin.is_component() {
            let outcome = self
                .run_component(
                    &plugin,
                    &context,
                    &operation,
                    &message.args,
                    sources,
                    progress,
                )
                .await;
            drop(permit);
            outcome
        } else if plugin.is_persistent() {
            self.run_persistent(
                &plugin,
                &context,
                progress,
                message,
                permit,
                &mut place.nested,
            )
            .await
        } else {
            let result = self
                .run_on_demand(&plugin, &context, progress, message)
                .await;
            drop(permit);
            result
        };
        context.cancel.cancel();
        let checked = match outcome {
            Ok((result, files)) => check_answer(&plugin, &operation, &context, &result, files)
                .await
                .map(|outputs| Finished {
                    result,
                    outputs,
                    folder: context.folder.clone(),
                    _nested: place.nested,
                }),
            Err(error) => Err(error),
        };
        if let Some(folder) = &context.folder {
            context.tree.forget_output(&folder.id);
        }
        if plugin.is_component() {
            remaining(&plugin, context.deadline, &place.cancel)?;
        }
        checked
    }

    async fn run_on_demand(
        self: &Arc<Self>,
        plugin: &Arc<Plugin>,
        context: &Arc<CallContext>,
        progress: ProgressSink,
        message: HostCall,
    ) -> Outcome {
        remaining(plugin, context.deadline, &context.cancel)?;
        let (values, idle) = plugin.take_idle();
        let process = if let Some(process) = idle {
            process
        } else {
            let start = self.start_process(plugin, &context.cancel, &values);
            tokio::pin!(start);
            if let Ok(result) = timeout_at(context.deadline, &mut start).await {
                result?
            } else {
                // Let the launch reap the child and its helpers before returning.
                context.cancel.cancel();
                if let Ok(process) = start.await {
                    process.kill().await;
                }
                return Err(timed_out(plugin));
            }
        };
        if plugin.id.as_str() == backup::ID {
            // Never dispatch before the child holds its own lock. Do not
            // leave a worker with an instance lease in the idle pool.
            let outcome = match backup::check_worker(&self.environment) {
                Ok(()) => drive(&process, plugin, context, progress, message).await.0,
                Err(error) => Err(error),
            };
            process.stop(PING_PATIENCE).await;
            return outcome;
        }
        let (outcome, missing) = drive(&process, plugin, context, progress, message).await;
        if missing.is_some() {
            process.kill().await;
        } else if let Some(stale) = plugin.keep_idle(process, &values) {
            stale.stop(PING_PATIENCE).await;
        }
        outcome
    }

    async fn run_persistent(
        self: &Arc<Self>,
        plugin: &Arc<Plugin>,
        context: &Arc<CallContext>,
        progress: ProgressSink,
        message: HostCall,
        permit: Permit,
        nested: &mut Option<NestedGuard>,
    ) -> Outcome {
        let unavailable =
            || CallError::retryable(code::UNAVAILABLE, format!("{} is not running", plugin.id));
        let needs_site = plugin.approved.host.contains(&HostCapability::SiteIngress);
        if needs_site && self.environment.ingress.is_none() {
            return Err(refuse(
                code::UNAVAILABLE,
                format!(
                    "{} serves the site, so it needs a running RustHost",
                    plugin.id
                ),
            ));
        }
        self.start_service(plugin);
        if plugin.health().state == PluginState::Unhealthy {
            return Err(unavailable());
        }
        let mut current = plugin.current.subscribe();
        let ready = async {
            let process = current.wait_for(Option::is_some).await.ok()?;
            process.clone()
        };
        let process = tokio::select! {
            process = timeout(SERVICE_PATIENCE, ready) => process.ok().flatten(),
            () = context.cancel.cancelled() => return Err(cancelled()),
            () = sleep_until(context.deadline) => return Err(timed_out(plugin)),
        };
        let process = process.ok_or_else(unavailable)?;
        let (outcome, missing) = drive(&process, plugin, context, progress, message).await;
        if let Some(id) = missing {
            process.abandon(id, permit, nested.take());
            if !process.has_ended() && !process.ping(PING_PATIENCE).await {
                log::warn!("Plugin {} does not answer and is stopped", plugin.id);
                process.kill().await;
            }
        }

        outcome
    }
}

async fn wait_nested(
    waiting: Waiting,
    plugin: &Plugin,
    deadline: Instant,
    cancel: &CancellationToken,
) -> Result<Permit> {
    tokio::select! {
        biased;
        () = cancel.cancelled() => Err(cancelled()),
        () = sleep_until(deadline) => Err(timed_out(plugin)),
        permit = waiting.permit() => permit,
    }
}

/// If the plugin did not answer, return the outstanding call's number.
async fn drive(
    process: &Process,
    plugin: &Plugin,
    context: &Arc<CallContext>,
    progress: ProgressSink,
    mut message: HostCall,
) -> (Outcome, Option<u64>) {
    message.timeout_ms = match remaining(plugin, context.deadline, &context.cancel) {
        Ok(millis) => millis,
        Err(error) => return (Err(error), None),
    };
    let (id, mut answer) = match process.call(Arc::clone(context), progress, message) {
        Ok(sent) => sent,
        Err(error) => return (Err(error), None),
    };
    let reason = tokio::select! {
        biased;
        outcome = &mut answer => return outcome.map_or_else(
            |_ended| {
                let message = format!("{} ended while it was working", plugin.id);
                (Err(CallError::retryable(code::PLUGIN_CRASHED, message)), Some(id))
            },
            |outcome| (outcome, None),
        ),
        () = context.cancel.cancelled() => cancelled(),
        () = plugin.stopping.cancelled() => {
            refuse(code::CANCELLED, format!("{} is being stopped", plugin.id))
        }
        () = sleep_until(context.deadline) => timed_out(plugin),
        error = watch_output(context) => error,
    };
    // Also ends the calls it made to other plugins.
    context.cancel.cancel();
    process.cancel(id);
    match timeout(CANCEL_GRACE, &mut answer).await {
        // Backup stops accepting cancellation before exchange. A completed
        // publication must still be checked and reported as such.
        Ok(Ok(outcome)) if plugin.id.as_str() == backup::ID && reason.code == code::CANCELLED => {
            (outcome, None)
        }
        Ok(Ok(_)) => (Err(reason), None),
        _ => (Err(reason), Some(id)),
    }
}

/// Return once the files of the whole tree exceed their budget.
async fn watch_output(context: &CallContext) -> CallError {
    let Some(folder) = &context.folder else {
        return pending().await;
    };
    loop {
        sleep(MEASURE_INTERVAL).await;
        let measured = Arc::clone(folder);
        let written = spawn_blocking(move || measured.written()).await;
        match written {
            Ok(Ok(bytes)) if context.tree.record_output(&folder.id, bytes) => {}
            Ok(Ok(_)) => return context.tree.output_exceeded(),
            // A plugin may still be moving files during a sample.
            Ok(Err(error)) if error.kind() == std::io::ErrorKind::NotFound => {}
            Ok(Err(error)) => return failed("Cannot measure job output")(error),
            Err(error) => return failed("Cannot measure job output")(error),
        }
    }
}

fn prepare_folder(
    root: &std::path::Path,
    sources: &[Source],
    max_output_bytes: u64,
    cleanup: Option<TaskTrackerToken>,
) -> Result<(Arc<JobFolder>, JobMessage)> {
    let folder = JobFolder::create(root, cleanup)
        .map_err(failed("The job's folder could not be created"))?;
    let inputs = folder
        .add_inputs(sources)
        .map_err(failed("An input file could not be read"))?;
    let message = JobMessage {
        id: folder.id.clone(),
        dir: folder.path.to_string_lossy().into_owned(),
        max_output_bytes,
        inputs,
    };
    Ok((Arc::new(folder), message))
}

async fn check_answer(
    plugin: &Plugin,
    operation: &Operation,
    context: &CallContext,
    result: &Value,
    files: Vec<FileRef>,
) -> Result<Vec<Output>> {
    let schema = operation
        .result
        .as_deref()
        .and_then(|file| plugin.package.schema(file));
    if let Some(Err(problems)) = schema.map(|schema| schema.check(result)) {
        if plugin.is_component() {
            return Err(refuse(
                code::INTERNAL,
                "component result does not match its schema",
            ));
        }
        return Err(refuse(
            code::INTERNAL,
            format!(
                "{} returned a result that does not match its schema: {}",
                plugin.id,
                problems.join("; ")
            ),
        ));
    }
    let Some(folder) = &context.folder else {
        return Ok(Vec::new());
    };
    let slots = operation.outputs.clone();
    let checked = Arc::clone(folder);
    let (outputs, written) = on_disk(move || {
        Ok((
            checked.outputs(&files, &slots)?,
            checked
                .written()
                .map_err(failed("Cannot measure job output"))?,
        ))
    })
    .await?;
    if !context.tree.record_output(&folder.id, written) {
        return Err(context.tree.output_exceeded());
    }
    Ok(outputs)
}

async fn nested_sources(
    folder: Option<&Arc<JobFolder>>,
    inputs: Vec<FileRef>,
) -> Result<Vec<Source>> {
    if let Some(folder) = folder
        && !inputs.is_empty()
    {
        let folder = Arc::clone(folder);
        return on_disk(move || folder.sources(&inputs)).await;
    }
    Ok(Vec::new())
}

/// Move the outputs of a finished call into the folder of the calling job.
async fn deliver(
    outputs: Vec<Output>,
    from: Option<Arc<JobFolder>>,
    to: Option<Arc<JobFolder>>,
) -> Result<Vec<FileRef>> {
    let (Some(from), Some(to)) = (from, to) else {
        return Ok(Vec::new());
    };
    on_disk(move || to.receive(&from, outputs)).await
}

fn operator_files(request: &CallRequest) -> Result<Vec<Source>> {
    request
        .inputs
        .iter()
        .map(|input| {
            if !input.path.is_file() {
                return Err(refuse(
                    code::INVALID_ARGUMENTS,
                    format!("{} is not a file", input.path.display()),
                ));
            }
            let extension = input.path.extension().and_then(std::ffi::OsStr::to_str);
            let known = extension.map_or("application/octet-stream", |extension| {
                let media = mime::for_extension(extension);
                media.split_once(';').map_or(media, |(media, _)| media)
            });
            Ok(Source {
                slot: input.slot.clone(),
                path: input.path.clone(),
                media: input.media.clone().unwrap_or_else(|| known.to_owned()),
                is_stored: false,
            })
        })
        .collect()
}

/// What a running plugin may ask of the host.
pub struct PluginHost {
    engine: Arc<Engine>,
    plugin: Arc<Plugin>,
}

impl PluginHost {
    pub fn new(engine: &Arc<Engine>, plugin: &Arc<Plugin>) -> Self {
        Self {
            engine: Arc::clone(engine),
            plugin: Arc::clone(plugin),
        }
    }
}

impl HostSide for PluginHost {
    fn nested(
        &self,
        parent: Option<(Arc<CallContext>, NestedGuard)>,
        call: PluginCall,
        cancel: CancellationToken,
        progress: ProgressSink,
    ) -> BoxFuture<'static, Outcome> {
        let engine = Arc::clone(&self.engine);
        engine
            .nested(Arc::clone(&self.plugin), parent, call, cancel, progress)
            .boxed()
    }

    fn status(&self, status: Status) -> std::result::Result<(), String> {
        self.plugin.report_status(status)
    }
}
