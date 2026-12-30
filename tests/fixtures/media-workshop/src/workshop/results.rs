//! A completion task, a status request and periodic recovery can all see
//! the same job. Decide who keeps its files inside one write transaction.

use super::{Error, Value, database, explain, internal, jobs, json, log, media::Kind, text};
use crate::bindings::rusthost::app::{
    files,
    jobs::{Output, State},
};
use serde::Deserialize;

#[derive(Deserialize)]
struct Completion {
    job: String,
}

#[derive(Clone, Copy)]
enum Outcome<'a> {
    Converted(Option<&'a str>),
    Failed(&'a str),
    Cancelled,
}

pub(super) fn completed(payload: &str) -> Result<(), Error> {
    let completion: Completion = serde_json::from_str(payload).map_err(|_parse| internal())?;
    refresh(&completion.job).map(drop)
}

/// Return live progress only. A caller always reads a terminal state back
/// from the application record, even if another caller finished it first.
pub(super) fn refresh(job: &str) -> Result<Option<serde_json::Value>, Error> {
    let status = match jobs::status(job) {
        Ok(status) => status,
        Err(error) if error.code == "not-found" => {
            finish(
                job,
                Outcome::Failed("The server no longer has this job."),
                &[],
            )?;
            cleanup()?;
            return Ok(None);
        }
        Err(error) => return Err(error),
    };
    let outcome = match status.state {
        State::Queued => return Ok(Some(json!({"state": "queued"}))),
        State::Running => {
            let progress = status
                .progress
                .map(|p| json!({"stage": p.stage, "fraction": p.fraction}));
            return Ok(Some(json!({"state": "running", "progress": progress})));
        }
        State::Succeeded => Outcome::Converted(status.result_json.as_deref()),
        State::Failed => Outcome::Failed(
            status
                .error
                .as_ref()
                .map_or("Conversion failed.", |e| explain(&e.code).1),
        ),
        State::Cancelled => Outcome::Cancelled,
    };
    if let Err(error) = finish(job, outcome, &status.outputs) {
        if error.retryable || status.state != State::Succeeded {
            return Err(error);
        }
        // Recheck ownership in a fresh transaction before retiring anything.
        // A racing poll may have succeeded in the meantime.
        log::write(log::Level::Warn, "Unable to attach a result.");
        finish(
            job,
            Outcome::Failed("Could not store the converted file."),
            &status.outputs,
        )?;
    }
    cleanup()?;
    Ok(None)
}

fn finish(job: &str, outcome: Outcome<'_>, outputs: &[Output]) -> Result<(), Error> {
    let tx = database::begin()?;
    let found = tx.query(
        "SELECT kind, outcome FROM conversions WHERE job = ?1",
        &[text(job)],
    )?;
    let Some(row) = found.rows.first() else {
        // Registration can still win. Never delete an early result here.
        for output in outputs {
            tx.execute(
                "INSERT OR IGNORE INTO retired_files (file, job) VALUES (?1, ?2)",
                &[text(&output.file), text(job)],
            )?;
        }
        return tx.commit();
    };
    let [Value::Text(kind), previous] = row.as_slice() else {
        return Err(internal());
    };
    if !matches!(previous, Value::Null) {
        return Ok(());
    }
    let (state, message, file, details) = if let Outcome::Converted(result) = outcome {
        let [output] = outputs else {
            return Err(internal());
        };
        let details = Kind::parse(kind)
            .and_then(|media| media.details(output, result?))
            .ok_or_else(internal)?;
        tx.keep_file(&output.file)?;
        tx.execute("DELETE FROM retired_files WHERE job = ?1", &[text(job)])?;
        (
            "succeeded",
            Value::Null,
            text(&output.file),
            Value::Text(details),
        )
    } else {
        tx.execute(
            "UPDATE retired_files SET job = NULL WHERE job = ?1",
            &[text(job)],
        )?;
        for output in outputs {
            tx.execute(
                "INSERT OR IGNORE INTO retired_files (file) VALUES (?1)",
                &[text(&output.file)],
            )?;
        }
        let (state, message) = if let Outcome::Failed(message) = outcome {
            ("failed", text(message))
        } else {
            ("cancelled", Value::Null)
        };
        (state, message, Value::Null, Value::Null)
    };
    tx.execute(
        "UPDATE conversions SET outcome = ?1, message = ?2, output = ?3, details = ?4, source = NULL WHERE job = ?5",
        &[text(state), message, file, details, text(job)],
    )?;
    tx.commit()
}

fn cleanup() -> Result<(), Error> {
    let rows = database::query(
        "SELECT file FROM retired_files WHERE job IS NULL LIMIT 32",
        &[],
    )?;
    for row in rows.rows {
        let Some(Value::Text(file)) = row.first() else {
            return Err(internal());
        };
        match files::delete(file) {
            Ok(()) => (),
            Err(error) if error.code == "not-found" => (),
            Err(error) => return Err(error),
        }
        database::execute("DELETE FROM retired_files WHERE file = ?1", &[text(file)])?;
    }
    Ok(())
}

pub(super) fn maintain() -> Result<(), Error> {
    // A disconnected request can leave a reservation without a job. Retire
    // exactly those inputs whose reservations were removed in this batch.
    let tx = database::begin()?;
    let abandoned = tx.query(
        "DELETE FROM conversions WHERE id IN (SELECT id FROM conversions WHERE job IS NULL \
         AND created < datetime('now', '-10 minutes') ORDER BY id LIMIT 32) RETURNING source",
        &[],
    )?;
    for source in abandoned.rows {
        tx.execute("INSERT INTO retired_files (file) VALUES (?1)", &source)?;
    }
    // A parked output can still belong to an earlier reservation, including
    // one outside this batch. Registered jobs have a single owner in finish().
    tx.execute(
        "UPDATE retired_files SET job = NULL WHERE job IS NOT NULL AND NOT EXISTS \
         (SELECT 1 FROM conversions WHERE job = retired_files.job OR \
          (job IS NULL AND created <= retired_files.added))",
        &[],
    )?;
    tx.commit()?;
    cleanup()?;
    let pending = database::query(
        "SELECT job FROM conversions WHERE outcome IS NULL AND job IS NOT NULL ORDER BY id LIMIT 32",
        &[],
    )?;
    for row in pending.rows {
        if let [Value::Text(job)] = row.as_slice() {
            refresh(job)?;
        }
    }
    Ok(())
}
