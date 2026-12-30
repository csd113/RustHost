//! Private notes with attachments.
//!
//! `RustHost` keeps the data apart from other applications. Which account may
//! see which note is decided here: every query names the owner.

mod copies;
mod pages;

use rusthost::app::{
    database::{self, Value},
    http::{Content, Form, Request, Response, Upload},
    jobs, sessions, settings,
    types::{Error, Field},
};

mod bindings {
    wit_bindgen::generate!({
        world: "app-with-tasks",
        path: "../../../wit",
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
                "not-approved" | "not-installed" | "disabled" | "unavailable" | "incompatible"
                | "unknown-operation" => pages::problem(
                    503,
                    "The optional text plugin is unavailable. You can still use your notes and download the originals.",
                ),
                "unsupported-input" => pages::problem(422, "Use a plain text file for this copy."),
                "queue-full" => pages::problem(503, "The queue is full. Try copying again later."),
                "limit-exceeded" => {
                    pages::problem(413, "The site limit was reached. Try a smaller attachment.")
                }
                _ => Err(error),
            },
        }
    }

    fn run_task(name: String, payload: String) -> Result<(), Error> {
        match name.as_str() {
            "store-copy" => copies::store(&payload),
            "count-notes" => {
                copies::maintain()?;
                let sql = "INSERT INTO counts (notes) SELECT count(*) FROM notes";
                database::execute(sql, &[]).map(drop)
            }
            _ => Ok(()),
        }
    }
}

fn answer(request: &Request) -> Answer {
    match (request.route.as_str(), request.method.as_str()) {
        ("start", _) => {
            if current_account()?.is_some() {
                return Ok(redirect("/notes"));
            }
            let open = settings::get("open_registration")? == "true";
            Ok(pages::start(&sessions::form_token()?, open)?)
        }
        ("account", _) => register(&request.body.form()?),
        ("session", _) => sign_in(&request.body.form()?),
        ("sign-out", _) => {
            sessions::revoke()?;
            Ok(redirect("/"))
        }
        ("greeting", _) => {
            owner()?;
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
                ("notes", _) => list(owner, before(request)?),
                ("note", "POST") => change(owner, note_id(request)?, &request.body.form()?),
                ("note", _) => show(owner, note_id(request)?, before(request)?),
                ("delete", _) => delete(owner, note_id(request)?),
                ("file", _) => download(owner, note_id(request)?),
                ("copy", "POST") => copies::start(owner, note_id(request)?),
                ("copy", _) => copies::show(owner, note_id(request)?, request),
                ("copy-action", _) => copies::control(owner, note_id(request)?, request),
                ("result", _) => copies::download(owner, note_id(request)?, request),
                _ => Err(NOT_FOUND),
            }
        }
    }
}

// ── Accounts ─────────────────────────────────────────────────────────────────

// Use the same check on the sign-in page and on protected routes. A
// malformed session subject must not redirect between the two forever.
fn current_account() -> Result<Option<i64>, Error> {
    Ok(sessions::current()?.as_deref().and_then(record_id))
}

fn owner() -> Result<i64, Refusal> {
    current_account()?.ok_or(Refusal::SignIn)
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

fn before(request: &Request) -> Result<i64, Refusal> {
    query(request, "before").map(|id| id.unwrap_or(i64::MAX))
}

fn query(request: &Request, name: &str) -> Result<Option<i64>, Refusal> {
    request
        .query
        .iter()
        .find(|item| item.name == name)
        .map(|item| record_id(&item.value).ok_or(NOT_FOUND))
        .transpose()
}

fn list(owner: i64, before: i64) -> Answer {
    let sql = "SELECT id, substr(text, 1, 80) FROM notes WHERE owner = ?1 AND id < ?2 \
               ORDER BY id DESC LIMIT 26";
    let found = database::query(sql, &[Value::Integer(owner), Value::Integer(before)])?;
    let notes: Vec<_> = found
        .rows
        .into_iter()
        .filter_map(|row| match <[Value; 2]>::try_from(row) {
            Ok([Value::Integer(id), Value::Text(text)]) => Some((id, text)),
            _ => None,
        })
        .collect();
    Ok(pages::list(&notes, before, &sessions::form_token()?)?)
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
}

fn find(owner: i64, id: i64) -> Result<Note, Refusal> {
    let sql = "SELECT text, file, file_name FROM notes \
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
    })
}

fn show(owner: i64, id: i64, before: i64) -> Answer {
    let note = find(owner, id)?;
    let history = copies::history(owner, id, before)?;
    Ok(pages::note(
        id,
        &note,
        &history,
        before,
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
    let changed = database::execute(
        "DELETE FROM notes WHERE id = ?1 AND owner = ?2",
        &[Value::Integer(id), Value::Integer(owner)],
    )?;
    if changed == 0 {
        return Err(NOT_FOUND);
    }
    // The deletion and its file list have now both committed.
    copies::cleanup()?;
    Ok(redirect("/notes"))
}

fn download(owner: i64, id: i64) -> Answer {
    let note = find(owner, id)?;
    let file = note.file.ok_or(NOT_FOUND)?;
    let name = note.file_name.as_deref().unwrap_or("attachment");
    Ok(attachment(file, name))
}

fn attachment(file: String, name: &str) -> Response {
    let mut response = response(200, "application/octet-stream", Content::File(file));
    let name = name.replace(
        |c: char| !c.is_ascii() || c.is_control() || matches!(c, '"' | '\\' | '/'),
        "_",
    );
    response.headers.push(header(
        "content-disposition",
        &format!("attachment; filename=\"{name}\""),
    ));
    response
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

/// Notes only creates positive SQLite IDs. Treat a malformed or out-of-range
/// value like an absent record, without exposing parsing details to visitors.
fn record_id(value: &str) -> Option<i64> {
    match value.parse() {
        Ok(id) if id > 0 => Some(id),
        _ => None,
    }
}

fn note_id(request: &Request) -> Result<i64, Refusal> {
    record_id(param(request, "id")).ok_or(NOT_FOUND)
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
