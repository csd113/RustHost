//! Private notes with attachments.
//!
//! `RustHost` keeps the data apart from other applications. Which account may
//! see which note is decided here: every query names the owner.

mod pages;

use rusthost::app::{
    database::{self, Transaction, Value},
    files,
    http::{Content, Form, Request, Response, Upload},
    jobs::{self, Input, State},
    log, sessions, settings,
    types::{Error, Field},
};

mod bindings {
    wit_bindgen::generate!({
        world: "app-with-tasks",
        path: "../../wit",
        pub_export_macro: true,
    });
}
use bindings::{Guest, rusthost};

const MIN_PASSWORD_CHARS: usize = 10;
const MAX_NOTE_BYTES: usize = 100_000;
/// Attempts of one visitor to sign in or register, for each quarter hour.
const MAX_ATTEMPTS: u32 = 10;
const ATTEMPT_WINDOW_SECONDS: u32 = 900;

/// Why a request got no page.
enum Refusal {
    /// With words for the visitor.
    Status(u16, &'static str),
    SignIn,
    Host(Error),
}

impl From<Error> for Refusal {
    fn from(error: Error) -> Self {
        Self::Host(error)
    }
}

type Answer = Result<Response, Refusal>;

const NOT_FOUND: Refusal = Refusal::Status(404, "There is no such note.");

struct App;

bindings::export!(App with_types_in bindings);

impl Guest for App {
    fn handle(request: Request) -> Result<Response, Error> {
        match answer(&request) {
            Ok(response) => Ok(response),
            Err(Refusal::Status(status, words)) => pages::problem(status, words),
            Err(Refusal::SignIn) => Ok(redirect("/")),
            Err(Refusal::Host(error)) => match error.code.as_str() {
                "not-approved" | "not-installed" | "disabled" | "unavailable" => {
                    pages::problem(503, "This part of the site is not available.")
                }
                _ => Err(error),
            },
        }
    }

    fn run_task(name: String, payload: String) -> Result<(), Error> {
        match name.as_str() {
            "store-copy" => store_copy(&payload),
            "count-notes" => {
                let sql = "INSERT INTO counts (notes) SELECT count(*) FROM notes";
                database::execute(sql, &[]).map(drop)
            }
            _ => Ok(()),
        }
    }
}

fn answer(request: &Request) -> Answer {
    match (request.route.as_str(), request.method.as_str()) {
        ("start", _) => Ok(pages::start(&sessions::form_token()?)?),
        ("account", _) => register(&request.body.form()?),
        ("session", _) => sign_in(&request.body.form()?),
        ("sign-out", _) => {
            sessions::revoke()?;
            Ok(redirect("/"))
        }
        ("greeting", _) => {
            let answer = jobs::call("thing.bops", r#"{"count":3}"#)?;
            Ok(response(
                200,
                "application/json",
                Content::Bytes(answer.into()),
            ))
        }
        (route, method) => {
            let owner = owner()?;
            match (route, method) {
                ("notes", "POST") => add(owner, &request.body.form()?),
                ("notes", _) => list(owner),
                ("note", "POST") => change(owner, note_id(request)?, &request.body.form()?),
                ("note", _) => show(owner, note_id(request)?),
                ("delete", _) => delete(owner, note_id(request)?),
                ("file", _) => download(owner, note_id(request)?),
                ("copy", "POST") => copy(owner, note_id(request)?),
                ("copy", _) => copy_state(owner, note_id(request)?),
                ("copy-action", _) => control_copy(owner, note_id(request)?, request),
                _ => Err(NOT_FOUND),
            }
        }
    }
}

// ── Accounts ─────────────────────────────────────────────────────────────────

/// The account of the visitor.
fn owner() -> Result<i64, Refusal> {
    let subject = sessions::current()?.ok_or(Refusal::SignIn)?;
    subject.parse().map_err(|_| Refusal::SignIn)
}

fn check_attempts() -> Result<(), Refusal> {
    if sessions::allow("sign-in", MAX_ATTEMPTS, ATTEMPT_WINDOW_SECONDS)? {
        Ok(())
    } else {
        Err(Refusal::Status(429, "Too many attempts. Try again later."))
    }
}

fn register(form: &Form) -> Answer {
    check_attempts()?;
    if settings::get("open_registration")? != "true" {
        return Err(Refusal::Status(403, "This site takes no new accounts."));
    }
    let (name, password) = (field(form, "name").trim(), field(form, "password"));
    if name.is_empty() || name.chars().count() > 40 {
        return Err(Refusal::Status(
            422,
            "Choose a name of at most 40 characters.",
        ));
    }
    if password.chars().count() < MIN_PASSWORD_CHARS {
        return Err(Refusal::Status(
            422,
            "Choose a password of at least 10 characters.",
        ));
    }
    let hash = sessions::hash_password(password)?;
    let sql = "INSERT INTO accounts (name, password) VALUES (?1, ?2) \
               ON CONFLICT DO NOTHING RETURNING id";
    let transaction = database::begin()?;
    let made = transaction.query(sql, &[text(name), Value::Text(hash)])?;
    transaction.commit()?;
    match first(made.rows).as_deref() {
        Some([Value::Integer(id)]) => sessions::create(&id.to_string())?,
        _ => return Err(Refusal::Status(409, "This name is taken.")),
    }
    Ok(redirect("/notes"))
}

fn sign_in(form: &Form) -> Answer {
    check_attempts()?;
    let sql = "SELECT id, password FROM accounts WHERE name = ?1";
    let found = database::query(sql, &[text(field(form, "name").trim())])?;
    let password = field(form, "password");
    if let Some([Value::Integer(id), Value::Text(hash)]) = first(found.rows).as_deref() {
        if sessions::verify_password(password, hash)? {
            sessions::create(&id.to_string())?;
            return Ok(redirect("/notes"));
        }
    } else {
        // Takes as long as a wrong password, so names cannot be guessed.
        sessions::hash_password(password)?;
    }
    Err(Refusal::Status(401, "The name or the password is wrong."))
}

// ── Notes ────────────────────────────────────────────────────────────────────

fn list(owner: i64) -> Answer {
    let sql = "SELECT id, text FROM notes WHERE owner = ?1 ORDER BY id DESC LIMIT 100";
    let found = database::query(sql, &[Value::Integer(owner)])?;
    let notes: Vec<_> = found
        .rows
        .into_iter()
        .filter_map(|row| match <[Value; 2]>::try_from(row) {
            Ok([Value::Integer(id), Value::Text(text)]) => Some((id, text)),
            _ => None,
        })
        .collect();
    Ok(pages::list(&notes, &sessions::form_token()?)?)
}

fn add(owner: i64, form: &Form) -> Answer {
    let content = note_text(form)?;
    // Browsers send an empty part for a file field that was left empty.
    let upload = form.files.iter().find(|file| !file.file_name.is_empty());
    let transaction = database::begin()?;
    if let Some(upload) = upload {
        transaction.keep_file(&upload.file)?;
    }
    let name = |upload: &Upload| Value::Text(upload.file_name.clone());
    let made = transaction.query(
        "INSERT INTO notes (owner, text, file, file_name) VALUES (?1, ?2, ?3, ?4) RETURNING id",
        &[
            Value::Integer(owner),
            text(content),
            upload.map_or(Value::Null, |upload| text(&upload.file)),
            upload.map_or(Value::Null, name),
        ],
    )?;
    transaction.commit()?;
    match first(made.rows).as_deref() {
        Some([Value::Integer(id)]) => Ok(redirect(&format!("/notes/{id}"))),
        _ => Err(NOT_FOUND),
    }
}

struct Note {
    text: String,
    file: Option<String>,
    file_name: Option<String>,
    job: Option<String>,
    copy_result: Option<String>,
}

fn find(owner: i64, id: i64) -> Result<Note, Refusal> {
    let sql = "SELECT text, file, file_name, job, copy_result FROM notes \
               WHERE id = ?1 AND owner = ?2";
    let found = database::query(sql, &[Value::Integer(id), Value::Integer(owner)])?;
    let row = first(found.rows).ok_or(NOT_FOUND)?;
    let mut values = row.into_iter().map(|value| match value {
        Value::Text(text) => Some(text),
        _ => None,
    });
    let mut next = || values.next().flatten();
    Ok(Note {
        text: next().unwrap_or_default(),
        file: next(),
        file_name: next(),
        job: next(),
        copy_result: next(),
    })
}

fn show(owner: i64, id: i64) -> Answer {
    Ok(pages::note(
        id,
        &find(owner, id)?,
        &sessions::form_token()?,
    )?)
}

fn change(owner: i64, id: i64, form: &Form) -> Answer {
    let changed = database::execute(
        "UPDATE notes SET text = ?1 WHERE id = ?2 AND owner = ?3",
        &[
            text(note_text(form)?),
            Value::Integer(id),
            Value::Integer(owner),
        ],
    )?;
    if changed == 0 {
        return Err(NOT_FOUND);
    }
    Ok(redirect(&format!("/notes/{id}")))
}

fn delete(owner: i64, id: i64) -> Answer {
    let note = find(owner, id)?;
    let changed = database::execute(
        "DELETE FROM notes WHERE id = ?1 AND owner = ?2",
        &[Value::Integer(id), Value::Integer(owner)],
    )?;
    if changed == 0 {
        return Err(NOT_FOUND);
    }
    // Only after the note is gone, so that no note names a missing file.
    if let Some(file) = note.file {
        files::delete(&file)?;
    }
    Ok(redirect("/notes"))
}

fn download(owner: i64, id: i64) -> Answer {
    let note = find(owner, id)?;
    let file = note.file.ok_or(NOT_FOUND)?;
    let name = note.file_name.unwrap_or_default().replace(['"', '\\'], "_");
    let mut response = response(200, "application/octet-stream", Content::File(file));
    if name.is_ascii() {
        response.headers.push(header(
            "content-disposition",
            &format!("attachment; filename=\"{name}\""),
        ));
    }
    Ok(response)
}

// ── Copies by a plugin ───────────────────────────────────────────────────────

fn copy(owner: i64, id: i64) -> Answer {
    let file = find(owner, id)?.file.ok_or(NOT_FOUND)?;
    let input = Input {
        slot: "source".to_owned(),
        file,
    };
    let job = jobs::start(
        "thing.copy",
        r#"{"count":100}"#,
        &[input],
        Some("store-copy"),
    )?;
    database::execute(
        "UPDATE notes SET job = ?1, copy_result = NULL WHERE id = ?2 AND owner = ?3",
        &[Value::Text(job), Value::Integer(id), Value::Integer(owner)],
    )?;
    Ok(redirect(&format!("/notes/{id}/copy")))
}

fn copy_state(owner: i64, id: i64) -> Answer {
    let note = find(owner, id)?;
    let job = note.job.as_deref().ok_or(NOT_FOUND)?;
    let status = jobs::status(job)?;
    Ok(pages::copy(id, &note, &status, &sessions::form_token()?)?)
}

fn control_copy(owner: i64, id: i64, request: &Request) -> Answer {
    let job = find(owner, id)?.job.ok_or(NOT_FOUND)?;
    match param(request, "action") {
        "cancel" => jobs::cancel(&job)?,
        "retry" => {
            let job = jobs::retry(&job)?;
            database::execute(
                "UPDATE notes SET job = ?1, copy_result = NULL WHERE id = ?2 AND owner = ?3",
                &[Value::Text(job), Value::Integer(id), Value::Integer(owner)],
            )?;
        }
        _ => return Err(NOT_FOUND),
    }
    Ok(redirect(&format!("/notes/{id}/copy")))
}

/// Attach the finished copy to its note, in place of the original.
fn store_copy(payload: &str) -> Result<(), Error> {
    // `{"job":"<id>"}`, and an ID needs no escapes.
    let job = payload.split('"').nth(3).unwrap_or_default();
    let status = jobs::status(job)?;
    let transaction = database::begin()?;
    let result = match (status.state, status.outputs.first()) {
        (State::Succeeded, Some(output)) => {
            replace_file(&transaction, job, &output.file)?;
            "done"
        }
        (State::Cancelled, _) => "cancelled",
        _ => "failed",
    };
    transaction.execute(
        "UPDATE notes SET copy_result = ?1 WHERE job = ?2",
        &[text(result), text(job)],
    )?;
    transaction.commit()?;
    log::write(log::Level::Info, &format!("A copy ended: {result}."));
    Ok(())
}

fn replace_file(transaction: &Transaction, job: &str, file: &str) -> Result<(), Error> {
    let changed = transaction.execute(
        "UPDATE notes SET file = ?1 WHERE job = ?2",
        &[text(file), text(job)],
    )?;
    // The note may have been deleted meanwhile. Then nobody needs the copy.
    if changed > 0 {
        transaction.keep_file(file)?;
    }
    Ok(())
}

// ── Small helpers ────────────────────────────────────────────────────────────

fn text(text: &str) -> Value {
    Value::Text(text.to_owned())
}

fn first(rows: Vec<Vec<Value>>) -> Option<Vec<Value>> {
    rows.into_iter().next()
}

/// The first field with this name. A missing one is empty.
fn field<'a>(form: &'a Form, name: &str) -> &'a str {
    let found = form.fields.iter().find(|field| field.name == name);
    found.map_or("", |field| &field.value)
}

fn param<'a>(request: &'a Request, name: &str) -> &'a str {
    let found = request.params.iter().find(|field| field.name == name);
    found.map_or("", |field| &field.value)
}

fn note_id(request: &Request) -> Result<i64, Refusal> {
    param(request, "id").parse().map_err(|_| NOT_FOUND)
}

fn note_text(form: &Form) -> Result<&str, Refusal> {
    let content = field(form, "text").trim();
    if content.is_empty() || content.len() > MAX_NOTE_BYTES {
        return Err(Refusal::Status(422, "Write a note of at most 100 kB."));
    }
    Ok(content)
}

fn header(name: &str, value: &str) -> Field {
    Field {
        name: name.to_owned(),
        value: value.to_owned(),
    }
}

fn response(status: u16, media_type: &str, content: Content) -> Response {
    Response {
        status,
        headers: vec![header("content-type", media_type)],
        content,
    }
}

fn redirect(to: &str) -> Response {
    Response {
        status: 303,
        headers: vec![header("location", to)],
        content: Content::Empty,
    }
}
