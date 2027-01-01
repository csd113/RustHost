//! The host side of `wit/app.wit`.
//!
//! Every function checks what the operator approved, and ends at once when its
//! call is cancelled. Nothing here blocks a Tokio worker.

use std::{future::ready, sync::Arc, time::Duration};

use rusqlite::types::Value as SqlValue;
use rusthost_package::manifest::{OperationKind, app::AppCapability};
use serde_json::Value as Json;
use wasmtime::component::Resource;

use super::{
    bindings::rusthost::app::{
        assets, database, files, http, jobs, log as guest_log, sessions, settings, types,
    },
    call::{Call, OpenTransaction, RequestBody},
};
use crate::{
    app::{
        App,
        database::Rows,
        files::{FileStore, NewFile},
        jobs::{Input, JobRequest, cancelled, parse_args},
        web::{
            forms::Form,
            sessions::{self as visitor_sessions, Subject, Visitor},
        },
    },
    plugins::{
        failure::{CONFLICT, CallError, NOT_FOUND, Result, code, failed, refuse},
        jobs::execution::JobState,
    },
};

type Answer<T> = Result<T, types::Error>;

/// Bytes that a guest may take from a body at once.
const MAX_READ: usize = 1024 * 1024;
const MAX_ASSET_BYTES: u64 = 16 * 1024 * 1024;
/// Log output of one call.
const MAX_LOG_BYTES: usize = 64 * 1024;
const MAX_ACTION_BYTES: usize = 100;
/// Transactions and bodies that a guest may hold.
const MAX_WINDOW_SECS: u32 = 24 * 60 * 60;

impl From<CallError> for types::Error {
    fn from(error: CallError) -> Self {
        Self {
            code: error.code,
            message: error.message,
            retryable: error.retryable,
        }
    }
}

impl Call {
    fn app(&self) -> Result<&Arc<App>> {
        self.app.as_ref().ok_or_else(|| {
            refuse(
                code::UNAVAILABLE,
                "the application is only being checked and cannot use the host yet",
            )
        })
    }

    fn visitor(&mut self) -> Result<&mut Visitor> {
        self.visitor
            .as_mut()
            .ok_or_else(|| refuse(code::INVALID_ARGUMENTS, "a task has no visitor"))
    }

    /// Work that needs the writing connection would wait for the transaction
    /// of its own call.
    fn check_writer(&self) -> Result<()> {
        if self.transactions == 0 {
            return Ok(());
        }
        Err(refuse(
            CONFLICT,
            "commit or drop the open transaction first",
        ))
    }

    fn files(&self) -> Result<Arc<FileStore>> {
        self.app()?.files().cloned()
    }

    /// Run host work, and do not charge its time to the guest.
    async fn wait<T>(&mut self, work: impl AsyncFnOnce(&mut Self) -> Result<T>) -> Answer<T> {
        let since = std::time::Instant::now();
        let result = work(self).await;
        self.charge_wait(since);
        result.map_err(Into::into)
    }

    /// Write lines to the application's log, until this call wrote enough.
    pub(super) fn log_output(&mut self, bytes: &[u8]) {
        let Ok(app) = self.app() else {
            return;
        };
        let app = Arc::clone(app);
        let left = MAX_LOG_BYTES.saturating_sub(self.logged);
        if left == 0 {
            return;
        }
        let shown = bytes.get(..left).unwrap_or(bytes);
        for line in String::from_utf8_lossy(shown).lines() {
            if !line.trim().is_empty() {
                app.log.write(line);
            }
        }
        self.logged = self.logged.saturating_add(bytes.len());
        if self.logged >= MAX_LOG_BYTES {
            app.log
                .write("This call wrote too much; the rest is left out.");
        }
    }

    /// The upload with this ID, if it belongs to this call.
    fn upload(&self, id: &str) -> Option<Arc<NewFile>> {
        self.uploads.get(id).filter(|file| !file.is_kept()).cloned()
    }

    /// Whether the application has this file. The answer needs no `self`, which
    /// must not be borrowed while the guest waits.
    fn check_stored(&self, id: String) -> impl Future<Output = Result<()>> + Send + use<> {
        let app = self.app().cloned();
        let cancel = self.cancel.clone();
        async move {
            let app = app?;
            app.files()?
                .stored(app.database()?, &cancel, &id)
                .await
                .map(drop)
        }
    }

    /// Who is signed in, looked up once for each call.
    async fn subject(&mut self) -> Result<Option<String>> {
        match self.visitor()?.known_subject() {
            Subject::Unknown => {}
            Subject::Nobody => return Ok(None),
            Subject::SignedIn(name) => return Ok(Some(name)),
        }
        let app = Arc::clone(self.app()?);
        let Some(key) = self.visitor()?.session_key() else {
            return Ok(None);
        };
        let wanted = key.clone();
        let found = app
            .database()?
            .read(&self.cancel, move |link| {
                visitor_sessions::find(link, &wanted)
            })
            .await?;
        // The last use is saved now and then. That may fail without harm.
        if let Some((_, true)) = &found
            && self.transactions == 0
        {
            let touched = app
                .database()?
                .write(&self.cancel, move |link| {
                    visitor_sessions::touch(link, &key)
                })
                .await;
            if let Err(error) = touched {
                ::log::debug!("The use of a session was not recorded: {}", error.message);
            }
        }
        let subject = found.map(|(subject, _)| subject);
        self.visitor()?.remember(subject.clone());
        Ok(subject)
    }
}

fn to_sql(params: Vec<database::Value>) -> Vec<SqlValue> {
    params
        .into_iter()
        .map(|value| match value {
            database::Value::Null => SqlValue::Null,
            database::Value::Integer(number) => SqlValue::Integer(number),
            database::Value::Real(number) => SqlValue::Real(number),
            database::Value::Text(text) => SqlValue::Text(text),
            database::Value::Blob(bytes) => SqlValue::Blob(bytes),
        })
        .collect()
}

fn from_sql(found: Rows) -> database::Rows {
    let value = |value| match value {
        SqlValue::Null => database::Value::Null,
        SqlValue::Integer(number) => database::Value::Integer(number),
        SqlValue::Real(number) => database::Value::Real(number),
        SqlValue::Text(text) => database::Value::Text(text),
        SqlValue::Blob(bytes) => database::Value::Blob(bytes),
    };
    database::Rows {
        columns: found.columns,
        rows: found
            .rows
            .into_iter()
            .map(|row| row.into_iter().map(value).collect())
            .collect(),
    }
}

impl types::Host for Call {}

impl database::Host for Call {
    async fn query(&mut self, sql: String, params: Vec<database::Value>) -> Answer<database::Rows> {
        self.wait(async |call| {
            let app = call.app()?;
            app.need(AppCapability::Database)?;
            app.database()?
                .read(&call.cancel, move |link| {
                    link.query(&sql, to_sql(params), true)
                })
                .await
                .map(from_sql)
        })
        .await
    }

    async fn execute(&mut self, sql: String, params: Vec<database::Value>) -> Answer<u64> {
        self.wait(async |call| {
            let app = call.app()?;
            app.need(AppCapability::Database)?;
            call.check_writer()?;
            app.database()?
                .write(&call.cancel, move |link| {
                    link.in_transaction(|link| link.execute(&sql, to_sql(params)))
                })
                .await
        })
        .await
    }

    async fn begin(&mut self) -> Answer<Resource<OpenTransaction>> {
        self.wait(async |call| {
            let app = call.app()?;
            app.need(AppCapability::Database)?;
            call.check_writer()?;
            let transaction = app.database()?.begin(&call.cancel).await?;
            let open = OpenTransaction {
                transaction: Some(transaction),
                keeps: Vec::new(),
            };
            let handle = call
                .table
                .push(open)
                .map_err(failed("The transaction could not be opened"))?;
            call.transactions = call.transactions.saturating_add(1);
            Ok(handle)
        })
        .await
    }
}

impl Call {
    fn open(&self, this: &Resource<OpenTransaction>) -> Result<&crate::app::database::Transaction> {
        self.table
            .get(this)
            .map_err(failed("The transaction is not known"))?
            .transaction
            .as_ref()
            .ok_or_else(|| refuse(CONFLICT, "the transaction has ended"))
    }

    /// Take the transaction out, which ends it unless it is committed.
    fn close(&mut self, this: &Resource<OpenTransaction>) -> Result<OpenTransaction> {
        let open = self
            .table
            .get_mut(this)
            .map_err(failed("The transaction is not known"))?;
        let taken = OpenTransaction {
            transaction: open.transaction.take(),
            keeps: std::mem::take(&mut open.keeps),
        };
        if taken.transaction.is_some() {
            self.transactions = self.transactions.saturating_sub(1);
        }
        Ok(taken)
    }
}

impl database::HostTransaction for Call {
    async fn query(
        &mut self,
        this: Resource<OpenTransaction>,
        sql: String,
        params: Vec<database::Value>,
    ) -> Answer<database::Rows> {
        self.wait(async |call| {
            call.open(&this)?
                .run(&call.cancel, move |link| {
                    link.query(&sql, to_sql(params), false)
                })
                .await
                .map(from_sql)
        })
        .await
    }

    async fn execute(
        &mut self,
        this: Resource<OpenTransaction>,
        sql: String,
        params: Vec<database::Value>,
    ) -> Answer<u64> {
        self.wait(async |call| {
            call.open(&this)?
                .run(&call.cancel, move |link| link.execute(&sql, to_sql(params)))
                .await
        })
        .await
    }

    async fn keep_file(&mut self, this: Resource<OpenTransaction>, file: String) -> Answer<()> {
        self.wait(async |call| {
            call.files()?;
            let transaction = call.open(&this)?;
            let Some(upload) = call.upload(&file) else {
                return call.check_stored(file).await;
            };
            upload.flush().await?;
            let recorded = Arc::clone(&upload);
            transaction
                .run(&call.cancel, move |link| recorded.record(link))
                .await?;
            call.table
                .get_mut(&this)
                .map_err(failed("The transaction is not known"))?
                .keeps
                .push(upload);
            Ok(())
        })
        .await
    }

    async fn commit(&mut self, this: Resource<OpenTransaction>) -> Answer<()> {
        self.wait(async |call| {
            let OpenTransaction { transaction, keeps } = call.close(&this)?;
            transaction
                .ok_or_else(|| refuse(CONFLICT, "the transaction has ended"))?
                .commit(&call.cancel, move || {
                    for file in &keeps {
                        file.committed();
                    }
                })
                .await
        })
        .await
    }

    fn drop(
        &mut self,
        this: Resource<OpenTransaction>,
    ) -> impl Future<Output = wasmtime::Result<()>> + Send {
        if let Err(error) = self.close(&this) {
            ::log::debug!("A transaction was dropped twice: {}", error.message);
        }
        let deleted = self.table.delete(this).map(drop);
        ready(deleted.map_err(Into::into))
    }
}

impl http::Host for Call {}

impl Call {
    /// Take the body out of the table while it is read, so that the call stays
    /// usable.
    async fn with_body<T>(
        &mut self,
        this: &Resource<RequestBody>,
        work: impl AsyncFnOnce(&mut Self, &mut RequestBody) -> Result<T>,
    ) -> Result<T> {
        let unknown = "The body is not known";
        let slot = self.table.get_mut(this).map_err(failed(unknown))?;
        let mut body = std::mem::replace(slot, RequestBody::Spent);
        self.clock.pause();
        let result = work(self, &mut body).await;
        self.clock.resume();
        *self.table.get_mut(this).map_err(failed(unknown))? = body;
        result
    }

    /// Hand a form to the guest and remember its uploads.
    fn give_form(&mut self, form: Form) -> http::Form {
        let files = form
            .files
            .into_iter()
            .map(|upload| {
                let file = http::Upload {
                    field: upload.field,
                    file_name: upload.file_name,
                    media_type: upload.media,
                    size: upload.file.size(),
                    file: upload.file.id().to_owned(),
                };
                self.uploads.insert(file.file.clone(), upload.file);
                file
            })
            .collect();
        let fields = form
            .fields
            .into_iter()
            .filter(|(name, _)| name != visitor_sessions::TOKEN_FIELD)
            .map(|(name, value)| types::Field { name, value })
            .collect();
        http::Form { fields, files }
    }
}

impl http::HostBody for Call {
    async fn read(&mut self, this: Resource<RequestBody>, max: u32) -> Answer<Vec<u8>> {
        self.wait(async |call| {
            let max = usize::try_from(max).unwrap_or(MAX_READ).min(MAX_READ);
            call.with_body(&this, async |call, body| {
                let RequestBody::Stream { reader, kind } = body else {
                    return Err(refuse(CONFLICT, "this body was already read as a form"));
                };
                if max == 0 {
                    return Ok(Vec::new());
                }
                call.check_writer()?;
                *kind = None;
                let result = tokio::select! {
                    biased;
                    () = call.cancel.cancelled() => Err(cancelled()),
                    data = reader.read(max) => data,
                };
                call.body_too_large |= reader.is_too_large;
                result
            })
            .await
        })
        .await
    }

    async fn form(&mut self, this: Resource<RequestBody>) -> Answer<http::Form> {
        self.wait(async |call| {
            // Only a file in it needs the approval.
            let store = call.files().ok();
            let form = call
                .with_body(&this, async |call, body| {
                    if let RequestBody::Parsed(form) = body {
                        let form = std::mem::take(form);
                        *body = RequestBody::Spent;
                        return Ok(form);
                    }
                    let RequestBody::Stream {
                        reader,
                        kind: Some(kind),
                    } = body
                    else {
                        return Err(refuse(
                            code::INVALID_ARGUMENTS,
                            "the request has no form, or it was read before",
                        ));
                    };
                    // The visitor decides how long this takes.
                    call.check_writer()?;
                    let result = tokio::select! {
                        biased;
                        () = call.cancel.cancelled() => Err(cancelled()),
                        form = reader.form(kind, store.as_ref()) => form,
                    };
                    call.body_too_large |= reader.is_too_large;
                    *body = RequestBody::Spent;
                    result
                })
                .await?;
            Ok(call.give_form(form))
        })
        .await
    }

    fn drop(
        &mut self,
        this: Resource<RequestBody>,
    ) -> impl Future<Output = wasmtime::Result<()>> + Send {
        let deleted = self.table.delete(this).map(drop);
        ready(deleted.map_err(Into::into))
    }
}

impl files::Host for Call {
    async fn keep(&mut self, file: String) -> Answer<()> {
        self.wait(async |call| {
            let app = Arc::clone(call.app()?);
            app.files()?;
            let Some(upload) = call.upload(&file) else {
                return call.check_stored(file).await;
            };
            call.check_writer()?;
            upload.flush().await?;
            app.database()?
                .write(&call.cancel, move |link| {
                    upload.record(link)?;
                    upload.committed();
                    Ok(())
                })
                .await
        })
        .await
    }

    async fn delete(&mut self, file: String) -> Answer<()> {
        self.wait(async |call| {
            let app = Arc::clone(call.app()?);
            let store = app.files()?;
            if call.upload(&file).is_some() {
                // Dropping it deletes it.
                call.uploads.remove(&file);
                return Ok(());
            }
            call.check_writer()?;
            store.delete(app.database()?, &call.cancel, &file).await
        })
        .await
    }
}

const fn from_state(state: JobState) -> jobs::State {
    match state {
        JobState::Queued => jobs::State::Queued,
        JobState::Running => jobs::State::Running,
        JobState::Succeeded => jobs::State::Succeeded,
        JobState::Failed => jobs::State::Failed,
        JobState::Cancelled => jobs::State::Cancelled,
    }
}

impl jobs::Host for Call {
    async fn call(&mut self, operation: String, args: String) -> Answer<String> {
        self.wait(async |call| {
            let app = call.app()?;
            let checked = app.plugins.check_app_call(
                &app.approved.plugins,
                &operation,
                parse_args(&args)?,
                OperationKind::Request,
                std::iter::empty(),
            )?;
            app.plugins
                .app_request(&app.approved.id, checked, call.cancel.clone())
                .await
                .map(|result| result.to_string())
        })
        .await
    }

    async fn start(
        &mut self,
        operation: String,
        args: String,
        inputs: Vec<jobs::Input>,
        then: Option<String>,
    ) -> Answer<String> {
        self.wait(async |call| {
            call.check_writer()?;
            let uploads = inputs
                .iter()
                .filter_map(|input| call.upload(&input.file))
                .collect();
            let request = JobRequest {
                name: operation,
                is_task: false,
                is_scheduled: false,
                args,
                inputs: inputs
                    .into_iter()
                    .map(|input| Input {
                        slot: input.slot,
                        file: input.file,
                    })
                    .collect(),
                next: then,
                retry_of: None,
            };
            call.app()?.start_job(request, uploads, &call.cancel).await
        })
        .await
    }

    async fn start_task(&mut self, task: String, payload: String) -> Answer<String> {
        self.wait(async |call| {
            call.check_writer()?;
            let request = JobRequest {
                name: task,
                is_task: true,
                is_scheduled: false,
                args: payload,
                inputs: Vec::new(),
                next: None,
                retry_of: None,
            };
            call.app()?
                .start_job(request, Vec::new(), &call.cancel)
                .await
        })
        .await
    }

    async fn status(&mut self, job: String) -> Answer<jobs::JobStatus> {
        self.wait(async |call| {
            let status = call.app()?.job_status(&job, &call.cancel).await?;
            Ok(jobs::JobStatus {
                state: from_state(status.state),
                progress: status
                    .progress
                    .map(|(stage, fraction)| jobs::Progress { stage, fraction }),
                result_json: status.result,
                outputs: status
                    .outputs
                    .into_iter()
                    .map(|output| jobs::Output {
                        slot: output.slot,
                        file: output.file,
                        media_type: output.media,
                        size: output.size,
                    })
                    .collect(),
                error: status.error.map(Into::into),
            })
        })
        .await
    }

    async fn cancel(&mut self, job: String) -> Answer<()> {
        self.wait(async |call| call.app()?.cancel_job(&job, &call.cancel).await)
            .await
    }

    async fn retry(&mut self, job: String) -> Answer<String> {
        self.wait(async |call| {
            call.check_writer()?;
            call.app()?.retry_job(&job, &call.cancel).await
        })
        .await
    }
}

impl sessions::Host for Call {
    async fn hash_password(&mut self, password: String) -> Answer<String> {
        self.wait(async |call| {
            let app = call.app()?;
            app.need(AppCapability::Sessions)?;
            tokio::select! {
                () = call.cancel.cancelled() => Err(cancelled()),
                hash = app.passwords.hash(password) => hash,
            }
        })
        .await
    }

    async fn verify_password(&mut self, password: String, hash: String) -> Answer<bool> {
        self.wait(async |call| {
            let app = call.app()?;
            app.need(AppCapability::Sessions)?;
            tokio::select! {
                () = call.cancel.cancelled() => Err(cancelled()),
                is_right = app.passwords.verify(password, hash) => is_right,
            }
        })
        .await
    }

    async fn create(&mut self, subject: String) -> Answer<()> {
        self.wait(async |call| {
            let app = Arc::clone(call.app()?);
            app.need(AppCapability::Sessions)?;
            call.check_writer()?;
            let old = call.visitor()?.session_key();
            let name = subject.clone();
            let token = app
                .database()?
                .write(&call.cancel, move |link| {
                    visitor_sessions::create(link, &name, old.as_deref())
                })
                .await?;
            call.visitor()?.sign_in(token, subject);
            Ok(())
        })
        .await
    }

    async fn current(&mut self) -> Answer<Option<String>> {
        self.wait(async |call| {
            call.app()?.need(AppCapability::Sessions)?;
            call.subject().await
        })
        .await
    }

    async fn revoke(&mut self) -> Answer<()> {
        self.wait(async |call| {
            let app = Arc::clone(call.app()?);
            app.need(AppCapability::Sessions)?;
            call.check_writer()?;
            if let Some(key) = call.visitor()?.session_key() {
                app.database()?
                    .write(&call.cancel, move |link| {
                        visitor_sessions::revoke(link, &key)
                    })
                    .await?;
            }
            call.visitor()?.sign_out();
            Ok(())
        })
        .await
    }

    async fn revoke_all(&mut self, subject: String) -> Answer<()> {
        self.wait(async |call| {
            let app = Arc::clone(call.app()?);
            app.need(AppCapability::Sessions)?;
            call.check_writer()?;
            // The visitor may be one of them.
            if call.visitor.is_some() && call.subject().await?.as_ref() == Some(&subject) {
                call.visitor()?.sign_out();
            }
            app.database()?
                .write(&call.cancel, move |link| {
                    visitor_sessions::revoke_all(link, &subject)
                })
                .await
        })
        .await
    }

    async fn form_token(&mut self) -> Answer<String> {
        self.wait(async |call| {
            call.app()?.need(AppCapability::Sessions)?;
            call.visitor()?.form_token()
        })
        .await
    }

    async fn allow(&mut self, action: String, max: u32, window_seconds: u32) -> Answer<bool> {
        self.wait(async |call| {
            let app = Arc::clone(call.app()?);
            app.need(AppCapability::Sessions)?;
            if action.len() > MAX_ACTION_BYTES || !(1..=MAX_WINDOW_SECS).contains(&window_seconds) {
                return Err(refuse(
                    code::INVALID_ARGUMENTS,
                    "an action has up to 100 bytes and a window 1 second to 1 day",
                ));
            }
            call.subject().await?;
            let key = call.visitor()?.rate_key();
            let window = Duration::from_secs(window_seconds.into());
            Ok(app.rates.allow(&action, key, max, window))
        })
        .await
    }
}

impl assets::Host for Call {
    async fn read(&mut self, path: String) -> Answer<Vec<u8>> {
        self.wait(async |call| {
            let app = Arc::clone(call.app()?);
            let unreadable = "The asset could not be read";
            tokio::task::spawn_blocking(move || {
                app.folder
                    .read_asset(&path, MAX_ASSET_BYTES)
                    .map_err(failed(unreadable))?
                    .ok_or_else(|| refuse(NOT_FOUND, format!("there is no assets/{path}")))
            })
            .await
            .map_err(failed(unreadable))?
        })
        .await
    }
}

impl settings::Host for Call {
    async fn get(&mut self, name: String) -> Answer<String> {
        self.wait(async |call| {
            let value: Option<&Json> = call.app()?.values.settings.get(&name);
            value
                .map(ToString::to_string)
                .ok_or_else(|| refuse(NOT_FOUND, format!("there is no setting {name}")))
        })
        .await
    }

    async fn secret(&mut self, name: String) -> Answer<String> {
        self.wait(async |call| {
            call.app()?
                .values
                .secrets
                .get(&name)
                .cloned()
                .ok_or_else(|| refuse(NOT_FOUND, format!("the secret {name} is not set")))
        })
        .await
    }
}

impl guest_log::Host for Call {
    async fn write(&mut self, level: guest_log::Level, message: String) {
        let level = match level {
            guest_log::Level::Debug => "debug",
            guest_log::Level::Info => "info",
            guest_log::Level::Warn => "warn",
            guest_log::Level::Error => "error",
        };
        self.log_output(format!("[{level}] {message}").as_bytes());
    }
}
