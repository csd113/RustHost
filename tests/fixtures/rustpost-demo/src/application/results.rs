//! The completion task, a poll and maintenance may observe the same result.
//! A single writer decides whether to publish, release, or park the output.

use super::{Error, Kind, Value, database, files, internal, jobs, log, media, text};
use jobs::{JobStatus, Output, State};
use serde::Deserialize;

#[derive(Deserialize)]
struct Completion {
    job: String,
}

pub(super) struct Live {
    pub state: &'static str,
    pub stage: Option<String>,
    pub fraction: Option<f64>,
}

pub(super) fn completed(payload: &str) -> Result<(), Error> {
    let completion: Completion = serde_json::from_str(payload).map_err(|_parse| internal())?;
    refresh(&completion.job, false).map(drop)
}

pub(super) fn refresh(job: &str, cancelling: bool) -> Result<Option<Live>, Error> {
    // A queued job can resume after a restart without its in-memory stop
    // signal. Reassert the owner's request until the host reports an outcome.
    if cancelling
        && let Err(error) = jobs::cancel(job)
        && error.code != "not-found"
    {
        return Err(error);
    }
    let status = match jobs::status(job) {
        Ok(status) => status,
        Err(error) if error.code == "not-found" => JobStatus {
            state: State::Failed,
            progress: None,
            result_json: None,
            outputs: Vec::new(),
            error: Some(error),
        },
        Err(error) => return Err(error),
    };
    if matches!(status.state, State::Running | State::Queued) {
        let fraction = status
            .progress
            .as_ref()
            .and_then(|progress| progress.fraction);
        return Ok(Some(Live {
            state: if status.state == State::Running {
                "running"
            } else {
                "queued"
            },
            stage: status.progress.map(|progress| progress.stage),
            fraction,
        }));
    }
    finish(job, &status)?;
    clean_up();
    Ok(None)
}

fn finish(job: &str, status: &JobStatus) -> Result<(), Error> {
    let tx = database::begin()?;
    let found = tx.query(
        "SELECT kind, source IS NOT NULL FROM posts WHERE job = ?1",
        &[text(job)],
    )?;
    let Some(row) = found.rows.first() else {
        // The request may still be registering this job. It can reclaim
        // these files until its reservation is gone.
        for output in &status.outputs {
            tx.execute(
                "INSERT OR IGNORE INTO retired_files (file, job) VALUES (?1, ?2)",
                &[text(&output.file), text(job)],
            )?;
        }
        return tx.commit();
    };
    let [Value::Text(kind), Value::Integer(active)] = row.as_slice() else {
        return Err(internal());
    };
    if *active == 0 {
        return Ok(());
    }
    if let Some((output, details)) = checked(Kind::parse(kind)?, status) {
        match tx.keep_file(&output.file) {
            Ok(()) => {
                tx.execute("DELETE FROM retired_files WHERE job = ?1", &[text(job)])?;
                tx.execute(
                    "UPDATE posts SET state = 'published', published = CAST(unixepoch('subsec') * 1000 AS INTEGER), \
                     output = ?1, details = ?2, source = NULL WHERE job = ?3",
                    &[text(&output.file), Value::Text(details), text(job)],
                )?;
                return tx.commit();
            }
            Err(error) if error.code == "not-found" => (),
            Err(error) => return Err(error),
        }
    }

    // Cancellation can lose to publication. Only an actual cancelled result
    // is reported as such. A success with invalid metadata is a failure.
    tx.execute(
        "UPDATE retired_files SET job = NULL WHERE job = ?1",
        &[text(job)],
    )?;
    for output in &status.outputs {
        tx.execute(
            "INSERT OR IGNORE INTO retired_files (file) VALUES (?1)",
            &[text(&output.file)],
        )?;
    }
    let (state, message) = if status.state == State::Cancelled {
        ("cancelled", Value::Null)
    } else {
        let message = status.error.as_ref().map_or(
            "The converted file couldn’t be verified. Try another attachment.",
            |error| media::explain(&error.code).1,
        );
        ("failed", text(message))
    };
    tx.execute(
        "UPDATE posts SET state = ?1, message = ?2, source = NULL WHERE job = ?3",
        &[text(state), message, text(job)],
    )?;
    tx.commit()
}

fn checked(kind: Kind, status: &JobStatus) -> Option<(&Output, String)> {
    let (State::Succeeded, [output], Some(raw)) = (
        status.state,
        status.outputs.as_slice(),
        status.result_json.as_deref(),
    ) else {
        return None;
    };
    let details = kind.details(output, raw)?;
    Some((output, serde_json::to_string(&details).ok()?))
}

pub(super) fn clean_up() {
    // Publication or deletion already committed. A cleanup error must not
    // tell the user to repeat the mutation. The queue survives a restart.
    if retire().is_err() {
        log::write(log::Level::Warn, "File cleanup will be retried.");
    }
}

fn retire() -> Result<(), Error> {
    let found = database::query(
        "SELECT file FROM retired_files WHERE job IS NULL LIMIT 16",
        &[],
    )?;
    for row in found.rows {
        let [Value::Text(file)] = row.as_slice() else {
            return Err(internal());
        };
        match files::delete(file) {
            Ok(()) => (),
            Err(error) if error.code == "not-found" => (),
            Err(error) => return Err(error),
        }
        database::execute("DELETE FROM retired_files WHERE file = ?1", &row)?;
    }
    Ok(())
}

pub(super) fn maintain() -> Result<(), Error> {
    let tx = database::begin()?;
    // A disconnect between reservation, start and registration can leave
    // either a temporary input (already gone) or a kept one.
    let abandoned = tx.query(
        "DELETE FROM posts WHERE id IN (SELECT id FROM posts WHERE state = 'reserved' \
         AND created < unixepoch() - 600 ORDER BY id LIMIT 16) RETURNING source",
        &[],
    )?;
    for row in abandoned.rows {
        tx.execute(
            "INSERT OR IGNORE INTO retired_files (file) VALUES (?1)",
            &row,
        )?;
    }
    tx.execute(
        "UPDATE retired_files SET job = NULL WHERE file IN (SELECT file FROM retired_files r \
         WHERE job IS NOT NULL AND NOT EXISTS (SELECT 1 FROM posts \
         WHERE job = r.job OR (state = 'reserved' AND created <= r.added)) LIMIT 16)",
        &[],
    )?;
    tx.execute(
        "DELETE FROM posts WHERE id IN (SELECT id FROM posts WHERE state IN ('failed', 'cancelled') \
         AND created < unixepoch() - 86400 ORDER BY id LIMIT 16)",
        &[],
    )?;
    tx.commit()?;
    let pending = database::query(
        "SELECT job, state FROM posts WHERE source IS NOT NULL AND job IS NOT NULL ORDER BY id LIMIT 16",
        &[],
    )?;
    for row in pending.rows {
        let [Value::Text(job), Value::Text(state)] = row.as_slice() else {
            return Err(internal());
        };
        refresh(job, state == "cancelling")?;
    }
    retire()
}
