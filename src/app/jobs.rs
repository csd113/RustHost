//! Jobs of plugins and tasks of the application.
//!
//! Every state change is a row in the application's database. The shared
//! scheduler decides when something runs. Progress and cancellation exist only
//! while it does.

use std::{
    collections::HashMap,
    sync::{Arc, Mutex},
    time::Duration,
};

use rusqlite::OptionalExtension as _;
use rusthost_package::manifest::{OperationKind, app::AppCapability};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tokio_util::sync::CancellationToken;

use super::{
    App,
    database::Link,
    files::{NewFile, no_file},
};
use crate::plugins::{
    calls::dispatch::Finished,
    endpoint::random_name,
    failure::{CallError, NOT_FOUND, Result, code, failed, refuse},
    jobs::{execution::JobState, files::Source, scheduler::Waiting},
    plugin::lock,
};

const MAX_ARGS_BYTES: usize = 1024 * 1024;
const MAX_INPUTS: usize = 100;
/// Finished jobs whose results stay available. Provisional.
const MAX_FINISHED: i64 = 1_000;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Input {
    pub slot: String,
    pub file: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JobOutput {
    pub slot: String,
    pub file: String,
    pub media: String,
    pub size: u64,
}

/// What to run.
#[derive(Debug, Clone)]
pub struct JobRequest {
    /// The operation of a plugin or the name of a task.
    pub name: String,
    pub is_task: bool,
    pub is_scheduled: bool,
    pub args: String,
    pub inputs: Vec<Input>,
    /// A task to run once afterwards.
    pub next: Option<String>,
    pub retry_of: Option<String>,
}

pub struct Status {
    pub state: JobState,
    pub progress: Option<(String, Option<f64>)>,
    pub result: Option<String>,
    pub outputs: Vec<JobOutput>,
    pub error: Option<CallError>,
}

/// A job that waits or runs.
struct Live {
    cancel: CancellationToken,
    progress: Option<(String, Option<f64>)>,
}

#[derive(Default)]
pub struct Jobs(Mutex<HashMap<String, Live>>);

impl Jobs {
    fn add(&self, id: &str, cancel: CancellationToken) {
        let live = Live {
            cancel,
            progress: None,
        };
        lock(&self.0).insert(id.to_owned(), live);
    }

    /// Jobs that wait or run now.
    pub fn count(&self) -> usize {
        lock(&self.0).len()
    }
}

fn no_job(id: &str) -> CallError {
    let shown: String = id.chars().take(40).collect();
    refuse(NOT_FOUND, format!("there is no job {shown}"))
}

const fn is_finished(state: JobState) -> bool {
    !matches!(state, JobState::Queued | JobState::Running)
}

fn parse_state(text: &str) -> JobState {
    match text {
        "queued" => JobState::Queued,
        "running" => JobState::Running,
        "succeeded" => JobState::Succeeded,
        "cancelled" => JobState::Cancelled,
        _ => JobState::Failed,
    }
}

fn to_json(value: &impl Serialize) -> Result<String> {
    serde_json::to_string(value).map_err(failed("A job could not be recorded"))
}

/// Only the request and state are needed for recovery or retry.
struct Row {
    id: String,
    request: JobRequest,
    state: JobState,
}

fn read_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<(Row, String)> {
    let inputs: String = row.get("inputs")?;
    let request = JobRequest {
        name: row.get("name")?,
        is_task: row.get("is_task")?,
        is_scheduled: row.get("scheduled")?,
        args: row.get("args")?,
        inputs: Vec::new(),
        next: row.get("next")?,
        retry_of: row.get("retry_of")?,
    };
    let row = Row {
        id: row.get("id")?,
        request,
        state: parse_state(&row.get::<_, String>("state")?),
    };
    Ok((row, inputs))
}

fn with_inputs((mut row, inputs): (Row, String)) -> Result<Row> {
    row.request.inputs =
        serde_json::from_str(&inputs).map_err(failed("The record of a job is damaged"))?;
    Ok(row)
}

fn load(link: &Link, id: &str) -> Result<Row> {
    link.connection
        .query_row("SELECT * FROM _rusthost_jobs WHERE id = ?1", [id], read_row)
        .optional()
        .map_err(|error| link.explain(&error))?
        .ok_or_else(|| no_job(id))
        .and_then(with_inputs)
}

/// Polling a job does not need its arguments or input file list.
fn read_status(link: &Link, id: &str) -> Result<Status> {
    let sql = "SELECT state, CASE WHEN is_task THEN NULL ELSE result END, outputs, error \
               FROM _rusthost_jobs WHERE id = ?1";
    let (state, result, outputs, error) = link
        .connection
        .query_row(sql, [id], |row| {
            Ok((
                parse_state(&row.get::<_, String>(0)?),
                row.get(1)?,
                row.get::<_, String>(2)?,
                row.get::<_, Option<String>>(3)?,
            ))
        })
        .optional()
        .map_err(|error| link.explain(&error))?
        .ok_or_else(|| no_job(id))?;
    let damaged = "The record of a job is damaged";
    Ok(Status {
        state,
        progress: None,
        result,
        outputs: serde_json::from_str(&outputs).map_err(failed(damaged))?,
        error: error
            .as_deref()
            .map(serde_json::from_str)
            .transpose()
            .map_err(failed(damaged))?,
    })
}

fn insert(link: &Link, id: &str, request: &JobRequest) -> Result<()> {
    let inputs = to_json(&request.inputs)?;
    link.connection
        .execute(
            "INSERT INTO _rusthost_jobs (id, name, is_task, scheduled, args, inputs, next, \
             retry_of, state, outputs, created) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, 'queued', '[]', unixepoch())",
            (
                id,
                &request.name,
                request.is_task,
                request.is_scheduled,
                &request.args,
                inputs,
                &request.next,
                &request.retry_of,
            ),
        )
        .map(drop)
        .map_err(|error| link.explain(&error))
}

/// Publish a result and its follow-up together. A result or its file rows
/// may not fit even with the pages reserved for the host. A compact failure
/// can still fit. Dispatch only the task that was actually committed.
fn complete(
    link: &mut Link,
    id: &str,
    next: Option<(String, JobRequest)>,
    files: &[Arc<NewFile>],
    outcome: &Result<(Option<String>, String)>,
) -> Result<Option<(String, JobRequest)>> {
    link.with_spare(|link| {
        let recorded = link.in_transaction(|link| {
            files.iter().try_for_each(|file| file.record(link))?;
            record_end(link, id, next.as_ref(), outcome)
        });
        if let Err(problem) = recorded {
            log::error!(
                "The result of a job could not be saved: {}",
                problem.message
            );
            let failure = Err(problem);
            let retry = link.in_transaction(|link| record_end(link, id, next.as_ref(), &failure));
            if let Err(error) = retry {
                if next.is_none() {
                    return Err(error);
                }
                // A job left open would block its schedule indefinitely.
                log::error!("The follow-up task could not be saved: {}", error.message);
                link.in_transaction(|link| record_end(link, id, None, &failure))?;
                return Ok(None);
            }
        } else {
            for file in files {
                file.committed();
            }
        }
        Ok(next)
    })
}

/// Record how a job ended, and the task that follows it.
fn record_end(
    link: &Link,
    id: &str,
    next: Option<&(String, JobRequest)>,
    outcome: &Result<(Option<String>, String)>,
) -> Result<()> {
    let (state, result, outputs, error) = match outcome {
        Ok((result, outputs)) => (
            JobState::Succeeded,
            result.as_deref(),
            outputs.as_str(),
            None,
        ),
        Err(error) => {
            let state = if error.code == code::CANCELLED {
                JobState::Cancelled
            } else {
                JobState::Failed
            };
            (state, None, "[]", Some(to_json(error)?))
        }
    };
    if let Some((id, request)) = next {
        insert(link, id, request)?;
    }
    link.connection
        .execute(
            "UPDATE _rusthost_jobs SET state = ?2, result = ?3, outputs = ?4, error = ?5, \
         finished = unixepoch() WHERE id = ?1",
            (id, state.label(), result, outputs, error),
        )
        .map_err(|error| link.explain(&error))?;

    // A long job may already be outside the history window when it ends.
    // Keep its result while the task created by following() can still need
    // it, including across a restart. Finishing that task releases the row.
    link.connection
        .execute(
            "DELETE FROM _rusthost_jobs WHERE finished IS NOT NULL AND sequence <= \
             (SELECT max(sequence) FROM _rusthost_jobs) - ?1 AND \
             (next IS NULL OR NOT EXISTS (SELECT 1 FROM _rusthost_jobs task \
              WHERE task.is_task = 1 AND task.finished IS NULL AND task.name = _rusthost_jobs.next \
              AND task.args = json_object('job', _rusthost_jobs.id)))",
            [MAX_FINISHED],
        )
        .map(drop)
        .map_err(|error| link.explain(&error))
}

fn new_id() -> Result<String> {
    random_name(16)
        .map(|name| format!("job_{name}"))
        .map_err(failed("A job could not be named"))
}

/// The task that runs once when `id` has ended.
fn following(id: &str, request: &JobRequest) -> Result<Option<(String, JobRequest)>> {
    // Only a plugin job has a follow-up. A restored task must not
    // manufacture another one, including when dispatch was refused.
    if request.is_task {
        return Ok(None);
    }
    let Some(task) = &request.next else {
        return Ok(None);
    };
    let task = JobRequest {
        name: task.clone(),
        is_task: true,
        is_scheduled: false,
        args: json!({ "job": id }).to_string(),
        inputs: Vec::new(),
        next: None,
        retry_of: None,
    };
    Ok(Some((new_id()?, task)))
}

/// Jobs left behind by the last run: what was running has failed, and what
/// was waiting starts again. Blocking.
pub fn recover(link: &mut Link) -> Result<Vec<(String, JobRequest)>> {
    let list = |link: &Link, state: &str| -> Result<Vec<Row>> {
        let read = || -> rusqlite::Result<Vec<(Row, String)>> {
            link.connection
                .prepare("SELECT * FROM _rusthost_jobs WHERE state = ?1 ORDER BY sequence")?
                .query_map([state], read_row)?
                .collect()
        };
        read()
            .map_err(|error| link.explain(&error))?
            .into_iter()
            .map(with_inputs)
            .collect()
    };
    for row in list(link, JobState::Running.label())? {
        let next = following(&row.id, &row.request)?;
        let interrupted = CallError::retryable(
            code::HOST_RESTARTED,
            "RustHost stopped while this was running",
        );
        // The list of queued jobs below includes any committed follow-up.
        complete(link, &row.id, next, &[], &Err(interrupted))?;
    }
    let waiting = list(link, JobState::Queued.label())?;
    Ok(waiting
        .into_iter()
        .map(|row| (row.id, row.request))
        .collect())
}

impl App {
    /// Queue a job or task for the application's own code. `uploads` are inputs
    /// that are kept with it.
    pub async fn start_job(
        self: &Arc<Self>,
        request: JobRequest,
        uploads: Vec<Arc<NewFile>>,
        cancel: &CancellationToken,
    ) -> Result<String> {
        let args = parse_args(&request.args)?;
        for task in request
            .next
            .iter()
            .chain(request.is_task.then_some(&request.name))
        {
            self.check_task(task, request.is_scheduled)?;
        }
        let plugin = if request.is_task {
            None
        } else {
            let media = self.input_media(&request.inputs, &uploads, cancel).await?;
            let call = self.plugins.check_app_call(
                &self.approved.plugins,
                &request.name,
                args,
                OperationKind::Job,
                media
                    .iter()
                    .zip(&request.inputs)
                    .map(|((slot, media), input)| {
                        (slot.as_str(), media.as_str(), input.file.as_str())
                    }),
            )?;
            Some(call.plugin().clone())
        };
        for upload in &uploads {
            upload.flush().await?;
        }
        let waiting = self.plugins.scheduler.app_job(plugin.as_ref(), false)?;
        let id = new_id()?;
        let (row, saved) = (id.clone(), request.clone());
        self.database()?
            .write(cancel, move |link| {
                link.in_transaction(|link| {
                    uploads.iter().try_for_each(|upload| upload.record(link))?;
                    insert(link, &row, &saved)
                })?;
                for upload in &uploads {
                    upload.committed();
                }
                Ok(())
            })
            .await?;
        self.follow_job(id.clone(), request, waiting);
        Ok(id)
    }

    /// Queue what was accepted before, whatever the limits say now.
    pub fn resume_job(self: &Arc<Self>, id: String, request: JobRequest) {
        let plugin = (!request.is_task)
            .then(|| request.name.split_once('.'))
            .flatten()
            .and_then(|(plugin, _)| plugin.parse().ok());
        match self.plugins.scheduler.app_job(plugin.as_ref(), true) {
            Ok(waiting) => self.follow_job(id, request, waiting),
            Err(error) => log::error!("A job could not be queued again: {}", error.message),
        }
    }

    pub(super) fn check_task(&self, name: &str, scheduled: bool) -> Result<()> {
        self.need(AppCapability::Tasks)?;
        if self
            .manifest
            .task(name)
            .is_some_and(|task| !scheduled || task.every.is_some())
        {
            return Ok(());
        }
        Err(refuse(
            code::UNKNOWN_OPERATION,
            format!("app.toml does not declare this task: {name}"),
        ))
    }

    /// Slots and media types of stored files and new uploads.
    async fn input_media(
        &self,
        inputs: &[Input],
        uploads: &[Arc<NewFile>],
        cancel: &CancellationToken,
    ) -> Result<Vec<(String, String)>> {
        if inputs.len() > MAX_INPUTS {
            return Err(refuse(
                code::INVALID_ARGUMENTS,
                format!("a job can have {MAX_INPUTS} files"),
            ));
        }
        let mut media = Vec::new();
        for input in inputs {
            let upload = uploads.iter().find(|upload| upload.id() == input.file);
            let kind = if let Some(upload) = upload {
                upload.media.clone()
            } else {
                self.files()?
                    .stored(self.database()?, cancel, &input.file)
                    .await?
                    .media
            };
            media.push((input.slot.clone(), kind));
        }
        Ok(media)
    }

    /// Wait for a slot, run the job and record how it ended.
    fn follow_job(self: &Arc<Self>, id: String, request: JobRequest, waiting: Waiting) {
        let cancel = self.stopping.child_token();
        self.jobs.add(&id, cancel.clone());
        let app = Arc::clone(self);
        self.tracker.spawn(async move {
            let outcome = app.run_job(&id, &request, waiting, &cancel).await;
            // An orderly stop is like a crash for a job: the next start fails
            // what was running and starts again what was waiting.
            let next = if app.stopping.is_cancelled() && outcome.is_err() {
                None
            } else {
                app.end_job(&id, &request, outcome)
                    .await
                    .unwrap_or_else(|error| {
                        log::error!("The end of a job was not recorded: {}", error.message);
                        None
                    })
            };
            lock(&app.jobs.0).remove(&id);
            if let Some((id, request)) = next {
                app.resume_job(id, request);
            }
        });
    }

    async fn run_job(
        self: &Arc<Self>,
        id: &str,
        request: &JobRequest,
        waiting: Waiting,
        cancel: &CancellationToken,
    ) -> Result<Finished> {
        let permit = tokio::select! {
            biased;
            () = cancel.cancelled() => return Err(cancelled()),
            permit = waiting.permit() => permit?,
        };
        let row = id.to_owned();
        self.database()?
            .write(cancel, move |link| {
                link.connection
                    .execute(
                        "UPDATE _rusthost_jobs SET state = 'running' WHERE id = ?1",
                        [row],
                    )
                    .map(drop)
                    .map_err(|error| link.explain(&error))
            })
            .await?;
        if request.is_task {
            let result = self
                .run_task(
                    &request.name,
                    &request.args,
                    request.is_scheduled,
                    cancel.clone(),
                )
                .await;
            drop(permit);
            return result.map(|()| Finished::default());
        }
        self.check_required()?;
        let media = self.input_media(&request.inputs, &[], cancel).await?;
        let call = self.plugins.check_app_call(
            &self.approved.plugins,
            &request.name,
            parse_args(&request.args)?,
            OperationKind::Job,
            media
                .iter()
                .zip(&request.inputs)
                .map(|((slot, media), input)| (slot.as_str(), media.as_str(), input.file.as_str())),
        )?;
        let mut sources = Vec::new();
        for (input, (slot, media)) in request.inputs.iter().zip(media) {
            let path = self
                .files()?
                .locate(&input.file)
                .map_err(|_missing| no_file(&input.file))?;
            sources.push(Source {
                slot,
                path,
                media,
                is_stored: true,
            });
        }
        let (app, job) = (Arc::downgrade(self), id.to_owned());
        let progress = Arc::new(move |stage: String, fraction: Option<f64>| {
            if let Some(app) = app.upgrade()
                && let Some(live) = lock(&app.jobs.0).get_mut(&job)
            {
                live.progress = Some((stage, fraction));
            }
        });
        self.plugins
            .run_for_app(
                &self.approved.id,
                call,
                sources,
                permit,
                progress,
                cancel.clone(),
            )
            .await
    }

    /// Record the result with its files, all in one transaction. Returns the
    /// task that follows.
    async fn end_job(
        self: &Arc<Self>,
        id: &str,
        request: &JobRequest,
        outcome: Result<Finished>,
    ) -> Result<Option<(String, JobRequest)>> {
        let stored = match outcome {
            Ok(finished) => self.store_outputs(finished).await,
            Err(error) => Err(error),
        };
        let (files, outcome) = match stored {
            Ok((files, result, outputs)) => (files, Ok((result, outputs))),
            Err(error) => {
                self.log.write(&format!(
                    "{} {} ended: {}: {}",
                    if request.is_task { "Task" } else { "Job" },
                    request.name,
                    error.code,
                    error.message
                ));
                (Vec::new(), Err(error))
            }
        };
        let follow = following(id, request)?;
        let id = id.to_owned();
        // Not cancelled with the job: this is what remembers how it ended.
        let always = CancellationToken::new();
        self.database()?
            .write(&always, move |link| {
                complete(link, &id, follow, &files, &outcome)
            })
            .await
    }

    /// Move the outputs into the file store.
    async fn store_outputs(
        &self,
        finished: Finished,
    ) -> Result<(Vec<Arc<NewFile>>, Option<String>, String)> {
        let result = Some(finished.result.to_string());
        if finished.outputs.is_empty() {
            return Ok((Vec::new(), result, "[]".to_owned()));
        }
        let store = Arc::clone(self.files()?);
        tokio::task::spawn_blocking(move || {
            let mut files = Vec::new();
            let mut outputs = Vec::new();
            for output in &finished.outputs {
                let file = store.adopt(&output.path, &output.media)?;
                outputs.push(JobOutput {
                    slot: output.slot.clone(),
                    file: file.id().to_owned(),
                    media: file.media.clone(),
                    size: file.size(),
                });
                files.push(Arc::new(file));
            }
            // Only now: this deletes the job's folder.
            drop(finished);
            Ok((files, result, to_json(&outputs)?))
        })
        .await
        .map_err(failed("The outputs could not be stored"))?
    }

    pub async fn job_status(&self, id: &str, cancel: &CancellationToken) -> Result<Status> {
        let wanted = id.to_owned();
        let mut status = self
            .database()?
            .read(cancel, move |link| read_status(link, &wanted))
            .await?;
        if status.state == JobState::Running {
            status.progress = lock(&self.jobs.0)
                .get(id)
                .and_then(|live| live.progress.clone());
        }
        Ok(status)
    }

    /// Ask a job to stop. One that has ended already stays as it is.
    pub async fn cancel_job(&self, id: &str, cancel: &CancellationToken) -> Result<()> {
        let live = lock(&self.jobs.0).get(id).map(|live| live.cancel.clone());
        if let Some(live) = live {
            live.cancel();
            return Ok(());
        }
        self.job_status(id, cancel).await.map(drop)
    }

    pub async fn retry_job(
        self: &Arc<Self>,
        id: &str,
        cancel: &CancellationToken,
    ) -> Result<String> {
        let wanted = id.to_owned();
        let row = self
            .database()?
            .read(cancel, move |link| load(link, &wanted))
            .await?;
        if !is_finished(row.state) {
            return Err(refuse(
                crate::plugins::failure::CONFLICT,
                "the job has not ended yet",
            ));
        }
        let request = JobRequest {
            is_scheduled: false,
            retry_of: Some(row.id),
            ..row.request
        };
        self.start_job(request, Vec::new(), cancel).await
    }

    /// Run a task at its interval until the application stops.
    pub async fn keep_schedule(self: Arc<Self>, name: String, every: Duration) {
        loop {
            tokio::select! {
                () = self.stopping.cancelled() => return,
                () = tokio::time::sleep(every) => {}
            }
            if let Err(error) = self.run_scheduled(&name).await {
                self.log.write(&format!(
                    "Scheduled task {name} did not start: {}",
                    error.message
                ));
            }
        }
    }

    async fn run_scheduled(self: &Arc<Self>, name: &str) -> Result<()> {
        let wanted = name.to_owned();
        let is_open: bool = self
            .database()?
            .read(&self.stopping, move |link| {
                link.connection
                    .query_row(
                        "SELECT EXISTS (SELECT 1 FROM _rusthost_jobs WHERE scheduled = 1 \
                         AND name = ?1 AND state IN ('queued', 'running'))",
                        [wanted],
                        |row| row.get(0),
                    )
                    .map_err(|error| link.explain(&error))
            })
            .await?;
        if is_open {
            log::debug!("A scheduled task is still running and skips a turn");
            return Ok(());
        }
        let request = JobRequest {
            name: name.to_owned(),
            is_task: true,
            is_scheduled: true,
            args: "{}".to_owned(),
            inputs: Vec::new(),
            next: None,
            retry_of: None,
        };
        self.start_job(request, Vec::new(), &self.stopping)
            .await
            .map(drop)
    }
}

pub fn cancelled() -> CallError {
    refuse(code::CANCELLED, "the call was cancelled")
}

pub fn parse_args(text: &str) -> Result<Value> {
    if text.len() > MAX_ARGS_BYTES {
        return Err(refuse(
            code::LIMIT_EXCEEDED,
            "arguments may have at most 1 MiB",
        ));
    }
    serde_json::from_str(text).map_err(|error| {
        refuse(
            code::INVALID_ARGUMENTS,
            format!("the arguments are not JSON: {error}"),
        )
    })
}
