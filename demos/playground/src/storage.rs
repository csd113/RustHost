//! Host jobs provide short-lived status. Keep only ownership and retirement
//! records here, including when the browser closes before the last poll.
use super::{Error, Operation, Value, database, error, jobs, text};
use crate::bindings::rusthost::app::{files, log};
use serde::Deserialize;

pub(super) fn submit(
    owner: &str,
    op: &Operation,
    args: &str,
    inputs: &[jobs::Input],
    stress: bool,
) -> Result<i64, Error> {
    let tx = database::begin()?;
    let row = tx.query(
        "INSERT INTO runs(owner, operation, source, stress) VALUES (?1, ?2, ?3, ?4) RETURNING id",
        &[
            text(owner),
            text(&op.name),
            inputs.first().map_or(Value::Null, |i| text(&i.file)),
            Value::Integer(i64::from(stress)),
        ],
    )?;
    let Some([Value::Integer(id)]) = row.rows.first().map(Vec::as_slice) else {
        return Err(error("internal"));
    };
    tx.commit()?;
    let callback = if stress { "discard" } else { "finish" };
    let job = match jobs::start(&op.id, args, inputs, Some(callback)) {
        Ok(job) => job,
        Err(problem) => {
            database::execute("DELETE FROM runs WHERE id = ?1", &[Value::Integer(*id)])?;
            return Err(problem);
        }
    };
    if let Err(problem) = database::execute(
        "UPDATE runs SET job = ?1 WHERE id = ?2",
        &[text(&job), Value::Integer(*id)],
    ) {
        if jobs::cancel(&job).is_err() {
            log::write(log::Level::Warn, "Unable to stop an unclaimed job.");
        }
        return Err(problem);
    }
    Ok(*id)
}

#[derive(Deserialize)]
struct Completion {
    job: String,
}

pub(super) fn task(name: &str, payload: &str) -> Result<(), Error> {
    match name {
        "finish" | "discard" => {
            let done: Completion =
                serde_json::from_str(payload).map_err(|_invalid| error("internal"))?;
            finish(&done.job, name == "discard")?;
        }
        "cleanup" => {
            // Recover a missed callback or one that beat registration.
            let pending = database::query(
                "SELECT job, stress FROM runs WHERE job IS NOT NULL AND finished IS NULL ORDER BY id LIMIT 64",
                &[],
            )?;
            for row in pending.rows {
                if let [Value::Text(job), Value::Integer(stress)] = row.as_slice() {
                    finish(job, *stress != 0)?;
                }
            }
            let tx = database::begin()?;
            tx.execute(
                "DELETE FROM runs WHERE finished < datetime('now','-15 minutes')",
                &[],
            )?;
            let stale = tx.query(
                "DELETE FROM runs WHERE job IS NULL AND created < datetime('now','-10 minutes') RETURNING source",
                &[],
            )?;
            for row in stale.rows {
                if let [Value::Text(source)] = row.as_slice() {
                    retire(&tx, source, true)?;
                }
            }
            tx.commit()?;
        }
        _ => return Err(error("internal")),
    }
    let due = database::query(
        "SELECT file FROM retired WHERE due <= CURRENT_TIMESTAMP ORDER BY due LIMIT 64",
        &[],
    )?;
    for row in due.rows {
        if let [Value::Text(file)] = row.as_slice() {
            match files::delete(file) {
                Ok(()) => (),
                Err(problem) if problem.code == "not-found" => (),
                Err(problem) => return Err(problem),
            }
            database::execute("DELETE FROM retired WHERE file = ?1", &row)?;
        }
    }
    Ok(())
}

fn retire(tx: &database::Transaction, file: &str, now: bool) -> Result<(), Error> {
    tx.execute(
        "INSERT OR IGNORE INTO retired(file,due) VALUES (?1,datetime('now',?2))",
        &[
            text(file),
            text(if now { "+0 minutes" } else { "+15 minutes" }),
        ],
    )?;
    Ok(())
}

fn finish(job: &str, discard: bool) -> Result<(), Error> {
    let outputs = match jobs::status(job) {
        Ok(status) if matches!(status.state, jobs::State::Queued | jobs::State::Running) => {
            return Ok(());
        }
        Ok(status) => status.outputs,
        Err(problem) if problem.code == "not-found" => Vec::new(),
        Err(problem) => return Err(problem),
    };
    let tx = database::begin()?;
    for file in outputs {
        retire(&tx, &file.file, discard)?;
    }
    let row = tx.query("UPDATE runs SET finished = CURRENT_TIMESTAMP WHERE job = ?1 AND finished IS NULL RETURNING source", &[text(job)])?;
    if let Some([Value::Text(source)]) = row.rows.first().map(Vec::as_slice) {
        retire(&tx, source, true)?;
    }
    tx.commit()
}
