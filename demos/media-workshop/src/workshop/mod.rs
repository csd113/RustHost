//! Only the generated component bindings live outside this module.
#![forbid(unsafe_code)]
#![deny(warnings, raw_borrows_via_references)]
#![deny(clippy::all, clippy::pedantic, clippy::nursery, clippy::cargo)]
#![deny(
    clippy::as_conversions,
    clippy::indexing_slicing,
    clippy::string_slice,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::unreachable,
    clippy::todo,
    clippy::unimplemented,
    clippy::exit,
    clippy::map_err_ignore,
    clippy::unused_result_ok,
    clippy::dbg_macro,
    clippy::mem_forget,
    clippy::rest_pattern_accessible_field,
    clippy::unnecessary_rest_pattern,
    clippy::allow_attributes,
    clippy::allow_attributes_without_reason
)]

mod accounts;
mod conversions;
mod media;
mod results;

use crate::bindings::{
    Guest,
    rusthost::app::{
        database::{self, Value},
        http::{Content, Form, Request, Response},
        jobs, log, sessions, settings,
        types::{Error, Field},
    },
};
use serde_json::json;

pub struct App;

enum Problem {
    Request(u16, &'static str),
    Host(Error),
}

impl From<Error> for Problem {
    fn from(error: Error) -> Self {
        Self::Host(error)
    }
}

type Answer = Result<Response, Problem>;
const MISSING: Problem = Problem::Request(404, "Conversion not found.");

impl Guest for App {
    fn handle(request: Request) -> Result<Response, Error> {
        match answer(&request) {
            Ok(response) => Ok(response),
            Err(Problem::Request(status, message)) => Ok(problem(status, message)),
            Err(Problem::Host(error)) => {
                let (status, message) = explain(&error.code);
                Ok(problem(status, message))
            }
        }
    }

    fn run_task(name: String, payload: String) -> Result<(), Error> {
        match name.as_str() {
            "record-conversion" => results::completed(&payload),
            "maintain" => results::maintain(),
            _ => Err(internal()),
        }
    }
}

fn answer(request: &Request) -> Answer {
    // Same-origin requests can pass the host's origin check even after a
    // different tab signs in. Keep the page tied to the session it displayed.
    if let Some(page) = request.headers.iter().find(|h| h.name == "x-csrf-token")
        && page.value != sessions::form_token()?
    {
        return Err(Problem::Request(
            409,
            "Your session changed. Reload and check the account before trying again.",
        ));
    }
    match request.route.as_str() {
        "image-session" | "video-session" | "workshop-session" => accounts::session(&request.route),
        "register" | "sign-in" => {
            accounts::enter(&request.body.form()?, request.route == "register")
        }
        "sign-out" => {
            sessions::revoke()?;
            Ok(json_response(200, &json!({})))
        }
        route => {
            let owner = accounts::owner()?;
            match route {
                "image" => conversions::start(owner, media::Kind::Image, &request.body.form()?),
                "video" => conversions::start(owner, media::Kind::Video, &request.body.form()?),
                "history" => conversions::history(owner, &request.query),
                "status" | "cancel" | "preview" | "download" => {
                    let id = number(field(&request.params, "id")?).ok_or(MISSING)?;
                    conversions::access(owner, id, route)
                }
                _ => Err(MISSING),
            }
        }
    }
}

fn number(value: &str) -> Option<i64> {
    value.parse().ok().filter(|n| *n > 0)
}

fn field<'a>(fields: &'a [Field], name: &str) -> Result<&'a str, Problem> {
    let mut found = fields.iter().filter(|item| item.name == name);
    match (found.next(), found.next()) {
        (Some(item), None) => Ok(&item.value),
        _ => Err(Problem::Request(
            400,
            "Check the form fields and try again.",
        )),
    }
}

fn text(value: &str) -> Value {
    Value::Text(value.to_owned())
}

fn header(name: &str, value: &str) -> Field {
    Field {
        name: name.to_owned(),
        value: value.to_owned(),
    }
}

fn response(status: u16, media: &str, content: Content) -> Response {
    Response {
        status,
        headers: vec![
            header("content-type", media),
            header("cache-control", "private, no-store"),
        ],
        content,
    }
}

fn json_response(status: u16, data: &serde_json::Value) -> Response {
    response(
        status,
        "application/json",
        Content::Bytes(data.to_string().into_bytes()),
    )
}

fn problem(status: u16, message: &str) -> Response {
    json_response(status, &json!({ "error": message }))
}

fn internal() -> Error {
    Error {
        code: "internal".into(),
        message: "Unable to read a conversion record.".into(),
        retryable: false,
    }
}

// Never pass through plugin diagnostics, paths, SQL, or private file IDs.
fn explain(code: &str) -> (u16, &'static str) {
    match code {
        "not-installed" | "disabled" | "not-approved" | "incompatible" | "unavailable"
        | "unknown-operation" => (
            503,
            "This converter is unavailable. Ask the operator to check its plugin and permissions.",
        ),
        "unsupported-input" | "invalid-arguments" => (
            422,
            "The file is damaged or in an unsupported format. Choose a different file.",
        ),
        "queue-full" => (
            429,
            "The conversion queue is full. Wait for a job to finish.",
        ),
        "limit-exceeded" => (
            413,
            "A size, storage or processing limit was reached. Try a smaller file or ask the operator to check the limits.",
        ),
        "timed-out" => (
            504,
            "The job reached its time limit. Try a smaller file or ask the operator to extend the timeout.",
        ),
        "host-restarted" => (
            503,
            "The server restarted during this conversion. Submit the file again.",
        ),
        "plugin-crashed" => (
            503,
            "The converter stopped unexpectedly. Ask the operator to check the plugin.",
        ),
        _ => (
            500,
            "The request could not be completed. Refresh to check your history.",
        ),
    }
}
