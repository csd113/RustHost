//! The app owns the association between a note, an attempt and a result.
//! The host owns scheduling, live progress and the immutable file contents.

use super::{
    Answer, NOT_FOUND, Refusal, attachment, field, first, pages, param, query, record_id, redirect,
    rusthost::app::{
        database::{self, Value},
        files,
        http::Request,
        jobs::{self, Input, Output, State},
        log, sessions,
        types::Error,
    },
    text,
};

pub struct Entry {
    pub id: i64,
    pub started: String,
    pub outcome: Option<State>,
}

struct Attempt {
    id: i64,
    job: String,
    outcome: Option<State>,
}

fn outcome(value: &Value) -> Option<State> {
    match value {
        Value::Null => None,
        Value::Text(value) if value == "succeeded" => Some(State::Succeeded),
        Value::Text(value) if value == "cancelled" => Some(State::Cancelled),
        _ => Some(State::Failed),
    }
}

pub fn history(owner: i64, id: i64, before: i64) -> Result<Vec<Entry>, Error> {
    let found = database::query(
        "SELECT c.id, c.started, c.outcome FROM copies c JOIN notes n ON n.id = c.note \
         WHERE n.owner = ?1 AND n.id = ?2 AND c.id < ?3 AND c.job NOT GLOB 'pending:*' \
         ORDER BY c.id DESC LIMIT 26",
        &[
            Value::Integer(owner),
            Value::Integer(id),
            Value::Integer(before),
        ],
    )?;
    Ok(found
        .rows
        .into_iter()
        .filter_map(|row| match <[Value; 3]>::try_from(row) {
            Ok([Value::Integer(id), Value::Text(started), result]) => Some(Entry {
                id,
                started,
                outcome: outcome(&result),
            }),
            _ => None,
        })
        .collect())
}

fn lookup(owner: i64, id: i64, attempt: Option<i64>) -> Result<Attempt, Refusal> {
    let found = database::query(
        "SELECT c.id, c.job, c.outcome FROM copies c JOIN notes n ON n.id = c.note \
         WHERE n.owner = ?1 AND n.id = ?2 AND (?3 IS NULL OR c.id = ?3) \
         AND c.job NOT GLOB 'pending:*' ORDER BY c.id DESC LIMIT 1",
        &[
            Value::Integer(owner),
            Value::Integer(id),
            attempt.map_or(Value::Null, Value::Integer),
        ],
    )?;
    match first(found.rows).and_then(|row| <[Value; 3]>::try_from(row).ok()) {
        Some([Value::Integer(id), Value::Text(job), result]) => Ok(Attempt {
            id,
            job,
            outcome: outcome(&result),
        }),
        _ => Err(NOT_FOUND),
    }
}

pub fn download(owner: i64, id: i64, request: &Request) -> Answer {
    let attempt = record_id(param(request, "attempt")).ok_or(NOT_FOUND)?;
    let found = database::query(
        "SELECT c.file FROM copies c JOIN notes n ON n.id = c.note \
         WHERE n.owner = ?1 AND n.id = ?2 AND c.id = ?3 AND c.outcome = 'succeeded'",
        &[
            Value::Integer(owner),
            Value::Integer(id),
            Value::Integer(attempt),
        ],
    )?;
    match first(found.rows).and_then(|row| row.into_iter().next()) {
        Some(Value::Text(file)) => Ok(attachment(file, &format!("note-{id}-copy-{attempt}.txt"))),
        _ => Err(NOT_FOUND),
    }
}

pub fn start(owner: i64, id: i64) -> Answer {
    submit(owner, id, None)
}

/// A job may finish before start or retry returns its ID. Reserve the
/// attempt first so cleanup can wait for its result to be associated.
fn submit(owner: i64, id: i64, previous: Option<&str>) -> Answer {
    let transaction = database::begin()?;
    let made = transaction.query(
        "INSERT INTO copies (note, job) SELECT id, 'pending:' || hex(randomblob(16)) \
         FROM notes WHERE id = ?1 AND owner = ?2 AND file IS NOT NULL \
         RETURNING id, (SELECT file FROM notes WHERE id = ?1)",
        &[Value::Integer(id), Value::Integer(owner)],
    )?;
    let Some([Value::Integer(attempt), Value::Text(file)]) =
        first(made.rows).and_then(|row| <[Value; 2]>::try_from(row).ok())
    else {
        return Err(NOT_FOUND);
    };
    transaction.commit()?;

    let registered = match launch(file, previous) {
        Ok(job) => register(attempt, &job).inspect_err(|_| {
            if jobs::cancel(&job).is_err() {
                log::write(log::Level::Warn, "Could not stop an unclaimed copy.");
            }
        }),
        Err(error) => Err(error.into()),
    };
    if registered.is_err() {
        database::execute(
            "DELETE FROM copies WHERE id = ?1 AND job GLOB 'pending:*'",
            &[Value::Integer(attempt)],
        )?;
    }
    // The last reservation can have delayed another note's cleanup.
    if cleanup().is_err() {
        log::write(
            log::Level::Warn,
            "Copy cleanup will be retried by maintenance.",
        );
    }
    registered?;
    Ok(redirect(&format!("/notes/{id}/copy?attempt={attempt}")))
}

fn launch(file: String, previous: Option<&str>) -> Result<String, Error> {
    if let Some(job) = previous {
        match jobs::retry(job) {
            // The host may already have retired its copy of the request.
            Err(error) if error.code == "not-found" => {}
            result => return result,
        }
    }
    let input = Input {
        slot: "source".to_owned(),
        file,
    };
    jobs::start(
        "thing.copy",
        r#"{"count":100}"#,
        &[input],
        Some("store-copy"),
    )
}

fn register(attempt: i64, job: &str) -> Result<(), Refusal> {
    let transaction = database::begin()?;
    if transaction.execute(
        "UPDATE copies SET job = ?1 WHERE id = ?2 AND job GLOB 'pending:*'",
        &[text(job), Value::Integer(attempt)],
    )? != 1
    {
        // Deleting the note removed the reservation too. Never recreate it.
        return Err(NOT_FOUND);
    }
    // The completion task either already ran or will see the registered
    // attempt. Resolve an early result before releasing the writer.
    let status = jobs::status(job)?;
    if !matches!(status.state, State::Queued | State::Running) {
        save_result(&transaction, job, status.state, &status.outputs, true)?;
    }
    transaction.commit()?;
    Ok(())
}

pub fn show(owner: i64, id: i64, request: &Request) -> Answer {
    let attempt = lookup(owner, id, query(request, "attempt")?)?;
    let (state, progress) = match attempt.outcome {
        Some(state) => (state, None),
        None => refresh(&attempt.job)?,
    };
    Ok(pages::copy(
        id,
        attempt.id,
        state,
        progress.as_ref(),
        &sessions::form_token()?,
    )?)
}

pub fn control(owner: i64, id: i64, request: &Request) -> Answer {
    let form = request.body.form()?;
    let number = record_id(field(&form, "attempt")).ok_or(NOT_FOUND)?;
    let attempt = lookup(owner, id, Some(number))?;
    match param(request, "action") {
        "cancel" if attempt.outcome.is_none() => {
            jobs::cancel(&attempt.job)?;
            Ok(redirect(&format!("/notes/{id}/copy?attempt={number}")))
        }
        "retry" if attempt.outcome.is_some() => submit(owner, id, Some(&attempt.job)),
        "cancel" | "retry" => Err(Refusal::Status(
            409,
            "This copy changed. Refresh its status first.",
        )),
        _ => Err(NOT_FOUND),
    }
}

pub fn store(payload: &str) -> Result<(), Error> {
    // The host supplies {"job":"<id>"} and IDs never need escapes.
    let job = payload.split('"').nth(3).unwrap_or_default();
    refresh(job).map(drop)
}

/// A page or the periodic task can finish the same work if the completion
/// task was interrupted. Only an unfinished row can acquire a result.
fn refresh(job: &str) -> Result<(State, Option<jobs::Progress>), Error> {
    let status = match jobs::status(job) {
        Ok(status) => status,
        Err(error) if error.code == "not-found" => {
            // The task may have committed between our page lookup and
            // this read. Preserve any outcome it has already saved.
            return Ok((finish(job, State::Failed, &[])?, None));
        }
        Err(error) => return Err(error),
    };
    if matches!(status.state, State::Queued | State::Running) {
        return Ok((status.state, status.progress));
    }
    let state = match finish(job, status.state, &status.outputs) {
        Ok(state) => state,
        Err(_) if matches!(status.state, State::Succeeded) => {
            // The output may be valid but impossible to attach. In a fresh
            // transaction either observe a concurrent save or retire it.
            log::write(log::Level::Error, "Could not attach a copy to its note.");
            finish(job, State::Failed, &status.outputs)?
        }
        Err(error) => return Err(error),
    };
    cleanup()?;
    Ok((state, None))
}

fn finish(job: &str, state: State, outputs: &[Output]) -> Result<State, Error> {
    let transaction = database::begin()?;
    let found = transaction.query("SELECT outcome FROM copies WHERE job = ?1", &[text(job)])?;
    if let Some(state) = found
        .rows
        .first()
        .and_then(|row| row.first())
        .and_then(outcome)
    {
        return Ok(state);
    }
    let result = save_result(&transaction, job, state, outputs, !found.rows.is_empty())?;
    transaction.commit()?;
    Ok(result)
}

fn save_result(
    transaction: &database::Transaction,
    job: &str,
    state: State,
    outputs: &[Output],
    registered: bool,
) -> Result<State, Error> {
    let kept = if registered
        && matches!(state, State::Succeeded)
        && let Some(output) = outputs.iter().find(|item| item.slot == "copy")
    {
        transaction.keep_file(&output.file)?;
        transaction.execute(
            "DELETE FROM retired_files WHERE file = ?1",
            &[text(&output.file)],
        )?;
        Some(output.file.as_str())
    } else {
        None
    };
    for output in outputs {
        if kept != Some(output.file.as_str()) {
            transaction.execute(
                "INSERT OR IGNORE INTO retired_files VALUES (?1)",
                &[text(&output.file)],
            )?;
        }
    }
    let (result, label) = match (state, kept) {
        (State::Succeeded, Some(_)) => (State::Succeeded, "succeeded"),
        (State::Cancelled, _) => (State::Cancelled, "cancelled"),
        _ => (State::Failed, "failed"),
    };
    transaction.execute(
        "UPDATE copies SET outcome = ?1, file = ?2 WHERE job = ?3",
        &[text(label), kept.map_or(Value::Null, text), text(job)],
    )?;
    Ok(result)
}

/// Do bounded work per call. Another caller or a previous interrupted pass
/// may already have deleted the file before its row was cleared.
pub fn cleanup() -> Result<(), Error> {
    // Unknown results can belong to a launch whose job ID is not yet
    // available. Registration claims its own file in the same transaction.
    let found = database::query(
        "SELECT file FROM retired_files WHERE NOT EXISTS \
         (SELECT 1 FROM copies WHERE job GLOB 'pending:*') LIMIT 32",
        &[],
    )?;
    for row in found.rows {
        if let Some(Value::Text(file)) = row.first() {
            match files::delete(file) {
                Ok(()) => (),
                Err(error) if error.code == "not-found" => (),
                Err(error) => return Err(error),
            }
            database::execute("DELETE FROM retired_files WHERE file = ?1", &[text(file)])?;
        }
    }
    Ok(())
}

pub fn maintain() -> Result<(), Error> {
    // An interrupted submission can leave a reservation without a job.
    database::execute(
        "DELETE FROM copies WHERE id IN (SELECT id FROM copies WHERE job GLOB 'pending:*' \
         AND started < datetime('now', '-10 minutes') ORDER BY id LIMIT 32)",
        &[],
    )?;
    cleanup()?;
    let found = database::query(
        "SELECT job FROM copies WHERE outcome IS NULL AND job NOT GLOB 'pending:*' \
         ORDER BY id LIMIT 32",
        &[],
    )?;
    for row in found.rows {
        if let Some(Value::Text(job)) = row.first() {
            refresh(job)?;
        }
    }
    Ok(())
}
