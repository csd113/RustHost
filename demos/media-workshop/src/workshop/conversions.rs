use super::{
    Answer, Error, Form, MISSING, Problem, Value, database, field, internal, jobs, json,
    json_response, log, media::Kind, number, results, text,
};
use crate::bindings::rusthost::app::{http::Upload, types::Field};

pub(super) fn start(owner: i64, kind: Kind, form: &Form) -> Answer {
    let args = kind.validate(form)?;
    let [file] = form.files.as_slice() else {
        return Err(Problem::Request(400, "Choose one file."));
    };
    let id = reserve(owner, kind, file)?;
    let input = jobs::Input {
        slot: "source".into(),
        file: file.file.clone(),
    };
    let job = match jobs::start(kind.operation(), args, &[input], Some("record-conversion")) {
        Ok(job) => job,
        Err(error) => {
            // A rejected upload is temporary and belongs to the request.
            database::execute(
                "DELETE FROM conversions WHERE id = ?1 AND job IS NULL",
                &[Value::Integer(id)],
            )?;
            return Err(error.into());
        }
    };
    if let Err(error) = register(id, &job) {
        if jobs::cancel(&job).is_err() {
            log::write(log::Level::Warn, "Unable to stop an unclaimed conversion.");
        }
        return Err(error.into());
    }
    // The completion task may already have run, even for a job without
    // outputs. Once registered, leave retries to status checks and maintenance.
    if results::refresh(&job).is_err() {
        log::write(log::Level::Warn, "Conversion status will be checked again.");
    }
    Ok(json_response(202, &json!({ "id": id.to_string() })))
}

fn reserve(owner: i64, kind: Kind, file: &Upload) -> Result<i64, Error> {
    let name: String = file
        .file_name
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or_default()
        .chars()
        .filter(|ch| !ch.is_control())
        .take(120)
        .collect();
    let tx = database::begin()?;
    let row = tx.query(
        "INSERT INTO conversions (owner, kind, name, bytes, source) VALUES (?1, ?2, ?3, ?4, ?5) RETURNING id",
        &[Value::Integer(owner), text(kind.label()), Value::Text(name),
          Value::Integer(i64::try_from(file.size).map_err(|_overflow| internal())?), text(&file.file)],
    )?;
    tx.commit()?;
    match row.rows.first().map(Vec::as_slice) {
        Some([Value::Integer(id)]) => Ok(*id),
        _ => Err(internal()),
    }
}

fn register(id: i64, job: &str) -> Result<(), Error> {
    // jobs.start cannot run inside a write transaction.
    if database::execute(
        "UPDATE conversions SET job = ?1 WHERE id = ?2 AND job IS NULL",
        &[text(job), Value::Integer(id)],
    )? != 1
    {
        return Err(internal());
    }
    Ok(())
}

pub(super) fn access(owner: i64, id: i64, route: &str) -> Answer {
    let key = [Value::Integer(owner), Value::Integer(id)];
    let found = database::query(
        "SELECT kind, job, outcome, output FROM conversions WHERE owner = ?1 AND id = ?2 AND job IS NOT NULL",
        &key,
    )?;
    let Some([Value::Text(kind), Value::Text(job), outcome, output]) =
        found.rows.first().map(Vec::as_slice)
    else {
        return Err(MISSING);
    };
    if matches!(route, "preview" | "download") {
        let (Value::Text(state), Value::Text(file)) = (outcome, output) else {
            return Err(MISSING);
        };
        if state != "succeeded" {
            return Err(MISSING);
        }
        let kind = Kind::parse(kind).ok_or(MISSING)?;
        return Ok(kind.serve(id, file.clone(), route == "download"));
    }
    if matches!(outcome, Value::Null) {
        if route == "cancel" {
            jobs::cancel(job)?;
        }
        if let Some(live) = results::refresh(job)? {
            return Ok(json_response(200, &live));
        }
    }
    let saved = database::query(
        "SELECT outcome, message, details FROM conversions WHERE owner = ?1 AND id = ?2",
        &key,
    )?;
    let Some([state, message, details]) = saved.rows.first().map(Vec::as_slice) else {
        return Err(MISSING);
    };
    Ok(json_response(200, &terminal(state, message, details)?))
}

fn terminal(state: &Value, message: &Value, details: &Value) -> Result<serde_json::Value, Error> {
    let Value::Text(state) = state else {
        return Err(internal());
    };
    let message = match message {
        Value::Text(message) => Some(message),
        _ => None,
    };
    let details: Option<serde_json::Value> = match details {
        Value::Text(data) => Some(serde_json::from_str(data).map_err(|_parse| internal())?),
        _ => None,
    };
    Ok(json!({"state": state, "error": message, "details": details}))
}

pub(super) fn history(owner: i64, query: &[Field]) -> Answer {
    let before = if query.is_empty() {
        i64::MAX
    } else {
        number(field(query, "before")?).ok_or(MISSING)?
    };
    let rows = database::query(
        "SELECT id, kind, name, bytes, created, outcome, message, details FROM conversions \
         WHERE owner = ?1 AND id < ?2 AND job IS NOT NULL ORDER BY id DESC LIMIT 13",
        &[Value::Integer(owner), Value::Integer(before)],
    )?
    .rows;
    let mut entries = Vec::new();
    for row in rows.iter().take(12) {
        let [
            Value::Integer(id),
            Value::Text(kind),
            Value::Text(name),
            Value::Integer(bytes),
            Value::Text(created),
            outcome,
            message,
            details,
        ] = row.as_slice()
        else {
            return Err(internal().into());
        };
        let result = match outcome {
            Value::Null => None,
            _ => Some(terminal(outcome, message, details)?),
        };
        entries.push(json!({
            "id": id.to_string(), "kind": kind, "name": name, "bytes": bytes,
            "created": created, "result": result,
        }));
    }
    Ok(json_response(
        200,
        &json!({"entries": entries, "more": rows.len() > 12}),
    ))
}
