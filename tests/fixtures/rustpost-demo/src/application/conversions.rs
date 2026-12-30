//! Submission IDs are app-owned. Only the owner's requests reach the host job.

use super::{
    Answer, Error, Form, Kind, MISSING, Problem, Value, database, field, internal, jobs, json,
    json_response, log, media, posts, results, text,
};

pub(super) fn start(owner: i64, kind: Kind, form: &Form) -> Answer {
    let file = kind.upload(form)?;
    let body = posts::body(form)?;
    let alt = if form.fields.iter().any(|f| f.name == "alt") {
        field(&form.fields, "alt")?.trim()
    } else {
        ""
    };
    if alt.chars().count() > 300 || alt.contains('\0') {
        return Err(Problem(
            422,
            "Describe the attachment in 300 characters or fewer.",
        ));
    }
    let id = reserve(owner, kind, body, alt, &file.file)?;
    // jobs.start keeps the upload and needs its own database writer.
    let input = jobs::Input {
        slot: "source".into(),
        file: file.file.clone(),
    };
    let (operation, args) = kind.operation();
    let job = match jobs::start(operation, args, &[input], Some("record-conversion")) {
        Ok(job) => job,
        Err(error) => {
            // Rejected inputs are still temporary. Core releases them.
            database::execute(
                "DELETE FROM posts WHERE id = ?1 AND state = 'reserved'",
                &[Value::Integer(id)],
            )?;
            return Err(media::explain(&error.code));
        }
    };
    if let Err(error) = register(id, &job) {
        if jobs::cancel(&job).is_err() {
            log::write(log::Level::Warn, "Could not stop an unclaimed submission.");
        }
        return Err(error.into());
    }
    // A very short job can finish, including its task, before registration.
    if results::refresh(&job, false).is_err() {
        log::write(log::Level::Warn, "A submission needs another status check.");
    }
    Ok(json_response(202, &json!({ "id": id.to_string() })))
}

fn reserve(owner: i64, kind: Kind, body: String, alt: &str, source: &str) -> Result<i64, Problem> {
    let tx = database::begin()?;
    let made = tx.query(
        "INSERT INTO posts (owner, body, state, kind, alt, source) \
         SELECT ?1, ?2, 'reserved', ?3, ?4, ?5 \
         WHERE (SELECT count(*) FROM posts WHERE owner = ?1 AND source IS NOT NULL) < 4 \
         RETURNING id",
        &[
            Value::Integer(owner),
            Value::Text(body),
            text(kind.label()),
            text(alt),
            text(source),
        ],
    )?;
    let Some([Value::Integer(id)]) = made.rows.first().map(Vec::as_slice) else {
        return Err(Problem(
            429,
            "Four attachments are pending. Wait for one to finish.",
        ));
    };
    tx.commit()?;
    Ok(*id)
}

fn register(id: i64, job: &str) -> Result<(), Error> {
    if database::execute(
        "UPDATE posts SET job = ?1, state = 'processing' WHERE id = ?2 AND state = 'reserved'",
        &[text(job), Value::Integer(id)],
    )? != 1
    {
        return Err(internal());
    }
    Ok(())
}

pub(super) fn list(owner: i64) -> Answer {
    // At most four active rows per owner. Always return them before notices.
    let found = database::query(
        "SELECT id, kind, body, state, message FROM posts \
         WHERE owner = ?1 AND state <> 'published' AND job IS NOT NULL \
         ORDER BY (source IS NULL), id DESC LIMIT 12",
        &[Value::Integer(owner)],
    )?;
    let mut entries = Vec::new();
    for row in &found.rows {
        let [
            Value::Integer(id),
            Value::Text(kind),
            Value::Text(body),
            Value::Text(state),
            message,
        ] = row.as_slice()
        else {
            return Err(internal().into());
        };
        entries.push(json!({
            "id": id.to_string(), "kind": kind, "text": body, "state": state,
            "error": message_text(message),
        }));
    }
    Ok(json_response(200, &json!({ "submissions": entries })))
}

pub(super) fn access(owner: i64, id: i64, cancel: bool) -> Answer {
    let key = [Value::Integer(id), Value::Integer(owner)];
    let found = database::query(
        "SELECT job, source IS NOT NULL, state FROM posts WHERE id = ?1 AND owner = ?2",
        &key,
    )?;
    let Some([Value::Text(job), Value::Integer(active), Value::Text(state)]) =
        found.rows.first().map(Vec::as_slice)
    else {
        return Err(MISSING);
    };
    if *active != 0 {
        if cancel {
            database::execute(
                "UPDATE posts SET state = 'cancelling' WHERE id = ?1 AND owner = ?2 AND state = 'processing'",
                &key,
            )?;
        }
        let cancelling = cancel || state == "cancelling";
        if let Some(live) = results::refresh(job, cancelling)? {
            return Ok(json_response(
                200,
                &json!({
                    "state": live.state, "stage": live.stage, "fraction": live.fraction,
                    "cancelling": cancelling,
                }),
            ));
        }
    }
    // A racing status check or task may have saved the result first.
    let saved = database::query(
        "SELECT state, message FROM posts WHERE id = ?1 AND owner = ?2",
        &key,
    )?;
    let Some([Value::Text(state), message]) = saved.rows.first().map(Vec::as_slice) else {
        return Err(MISSING);
    };
    Ok(json_response(
        200,
        &json!({ "state": state, "error": message_text(message) }),
    ))
}

fn message_text(value: &Value) -> Option<&str> {
    match value {
        Value::Text(message) => Some(message),
        _ => None,
    }
}

pub(super) fn dismiss(owner: i64, id: i64) -> Answer {
    if database::execute(
        "DELETE FROM posts WHERE id = ?1 AND owner = ?2 AND state IN ('failed', 'cancelled')",
        &[Value::Integer(id), Value::Integer(owner)],
    )? != 1
    {
        return Err(MISSING);
    }
    Ok(json_response(200, &json!({})))
}
