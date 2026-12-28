use super::{
    Answer, BAD_FORM, Content, Error, Field, Form, Kind, MISSING, Problem, Value, database, field,
    internal, json, json_response, media::Details, number, response, results,
};

const PAGE_SIZE: usize = 12;

pub(super) fn body(form: &Form) -> Result<String, Problem> {
    // A textarea uses LF, but browsers send CRLF in multipart form data.
    let body = field(&form.fields, "text")?.trim().replace("\r\n", "\n");
    if body.is_empty() || body.chars().count() > 1000 || body.contains('\0') {
        return Err(Problem(422, "Write a post of 1–1,000 characters."));
    }
    Ok(body)
}

pub(super) fn publish(owner: i64, form: &Form) -> Answer {
    if !form.files.is_empty() {
        return Err(BAD_FORM);
    }
    let params = [Value::Integer(owner), Value::Text(body(form)?)];
    let tx = database::begin()?;
    let made = tx.query(
        "INSERT INTO posts (owner, body, state, published) \
         VALUES (?1, ?2, 'published', CAST(unixepoch('subsec') * 1000 AS INTEGER)) RETURNING id",
        &params,
    )?;
    let Some([Value::Integer(id)]) = made.rows.first().map(Vec::as_slice) else {
        return Err(internal().into());
    };
    tx.commit()?;
    Ok(json_response(201, &json!({ "id": id.to_string() })))
}

pub(super) fn edit(owner: i64, id: i64, form: &Form) -> Answer {
    if !form.files.is_empty() {
        return Err(BAD_FORM);
    }
    if database::execute(
        "UPDATE posts SET body = ?1, edited = 1 WHERE id = ?2 AND owner = ?3 AND state = 'published'",
        &[
            Value::Text(body(form)?),
            Value::Integer(id),
            Value::Integer(owner),
        ],
    )? != 1
    {
        return Err(MISSING);
    }
    Ok(json_response(200, &json!({})))
}

pub(super) fn delete(owner: i64, id: i64) -> Answer {
    if database::execute(
        "DELETE FROM posts WHERE id = ?1 AND owner = ?2 AND state = 'published'",
        &[Value::Integer(id), Value::Integer(owner)],
    )? != 1
    {
        return Err(MISSING);
    }
    results::clean_up();
    Ok(json_response(200, &json!({})))
}

pub(super) fn media(id: i64) -> Answer {
    let found = database::query(
        "SELECT kind, output FROM posts WHERE id = ?1 AND state = 'published' AND output IS NOT NULL",
        &[Value::Integer(id)],
    )?;
    let Some([Value::Text(kind), Value::Text(file)]) = found.rows.first().map(Vec::as_slice) else {
        return Err(MISSING);
    };
    Ok(response(
        200,
        Kind::parse(kind)?.mime(),
        Content::File(file.clone()),
    ))
}

pub(super) fn one(owner: Option<i64>, id: i64) -> Answer {
    let found = database::query("SELECT * FROM feed WHERE id = ?1", &[Value::Integer(id)])?;
    Ok(json_response(
        200,
        &post(found.rows.first().ok_or(MISSING)?, owner)?,
    ))
}

pub(super) fn list(owner: Option<i64>, query: &[Field]) -> Answer {
    let (time, id) = if query.is_empty() {
        (i64::MAX, i64::MAX)
    } else {
        let (time, id) = field(query, "before")?.split_once('-').ok_or(BAD_FORM)?;
        (number(time).ok_or(BAD_FORM)?, number(id).ok_or(BAD_FORM)?)
    };
    // Publication can happen long after reservation. Use both columns as
    // the cursor so deleting the last item on a page cannot break paging.
    let found = database::query(
        "SELECT * FROM feed WHERE (published, id) < (?1, ?2) \
         ORDER BY published DESC, id DESC LIMIT ?3",
        &[
            Value::Integer(time),
            Value::Integer(id),
            Value::Integer(i64::try_from(PAGE_SIZE + 1).map_err(|_overflow| internal())?),
        ],
    )?;
    let posts = found
        .rows
        .iter()
        .take(PAGE_SIZE)
        .map(|row| post(row, owner))
        .collect::<Result<Vec<_>, _>>()?;
    Ok(json_response(
        200,
        &json!({ "posts": posts, "more": found.rows.len() > PAGE_SIZE }),
    ))
}

fn post(row: &[Value], viewer: Option<i64>) -> Result<serde_json::Value, Error> {
    let [
        Value::Integer(id),
        Value::Integer(owner),
        Value::Text(name),
        Value::Text(body),
        Value::Integer(published),
        Value::Integer(edited),
        Value::Text(alt),
        details,
    ] = row
    else {
        return Err(internal());
    };
    let media: Option<Details> = match details {
        Value::Null => None,
        Value::Text(raw) => Some(serde_json::from_str(raw).map_err(|_parse| internal())?),
        _ => return Err(internal()),
    };
    Ok(json!({
        "id": id.to_string(), "author": name, "text": body,
        "published": published, "edited": *edited != 0, "mine": Some(*owner) == viewer,
        "alt": alt, "media": media,
    }))
}
