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

//! Requests use fresh instances. Only the database and host file store persist.

mod accounts;
mod conversions;
mod media;
mod posts;
mod results;

use crate::bindings::{
    Guest,
    rusthost::app::{
        database::{self, Value},
        files,
        http::{Content, Form, Request, Response},
        jobs, log, sessions, settings,
        types::{Error, Field},
    },
};
use media::Kind;
use serde_json::json;

pub struct App;

struct Problem(u16, &'static str);
type Answer = Result<Response, Problem>;

const MISSING: Problem = Problem(404, "This post is unavailable.");
const BAD_FORM: Problem = Problem(400, "Check the form and try again.");

impl From<Error> for Problem {
    fn from(error: Error) -> Self {
        match error.code.as_str() {
            "invalid-arguments" => BAD_FORM,
            "limit-exceeded" => Self(413, "This exceeds a site limit. Try a smaller submission."),
            _ => Self(
                500,
                "We couldn’t complete that request. Reload to check your posts.",
            ),
        }
    }
}

impl Guest for App {
    fn handle(request: Request) -> Result<Response, Error> {
        Ok(answer(&request).unwrap_or_else(|Problem(status, message)| {
            json_response(status, &json!({ "error": message }))
        }))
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
    // A same-origin request can pass core's origin check after a different
    // tab switches accounts. Tie each write to the page that initiated it.
    let token = request.headers.iter().find(|h| h.name == "x-csrf-token");
    if (request.method == "POST" || token.is_some())
        && token.map(|h| &h.value) != Some(&sessions::form_token()?)
    {
        return Err(Problem(
            409,
            "Your session changed. Reload and check the account before trying again.",
        ));
    }

    let owner = sessions::current()?.as_deref().and_then(number);
    let route = request.route.as_str();
    let id = || number(field(&request.params, "id")?).ok_or(MISSING);
    match route {
        "session" => accounts::session(owner),
        "register" | "sign-in" => accounts::enter(&request.body.form()?, route == "register"),
        "feed" => posts::list(owner, &request.query),
        "post" => posts::one(owner, id()?),
        "media" => posts::media(id()?),
        _ => {
            let owner = owner.ok_or(Problem(401, "Sign in to continue."))?;
            match route {
                "sign-out" => {
                    sessions::revoke()?;
                    Ok(json_response(200, &json!({})))
                }
                "publish" => posts::publish(owner, &request.body.form()?),
                "submit-image" => conversions::start(owner, Kind::Image, &request.body.form()?),
                "submit-video" => conversions::start(owner, Kind::Video, &request.body.form()?),
                "edit" => posts::edit(owner, id()?, &request.body.form()?),
                "delete" => posts::delete(owner, id()?),
                "submissions" => conversions::list(owner),
                "status" | "cancel" => conversions::access(owner, id()?, route == "cancel"),
                "dismiss" => conversions::dismiss(owner, id()?),
                _ => Err(MISSING),
            }
        }
    }
}

fn number(s: &str) -> Option<i64> {
    s.parse().ok().filter(|n| *n > 0)
}

fn field<'a>(fields: &'a [Field], name: &str) -> Result<&'a str, Problem> {
    let mut values = fields.iter().filter(|field| field.name == name);
    match (values.next(), values.next()) {
        (Some(field), None) => Ok(&field.value),
        _ => Err(BAD_FORM),
    }
}

fn text(value: &str) -> Value {
    Value::Text(value.to_owned())
}

fn response(status: u16, mime: &str, content: Content) -> Response {
    let header = |name: &str, value: &str| Field {
        name: name.to_owned(),
        value: value.to_owned(),
    };
    Response {
        status,
        headers: vec![
            header("content-type", mime),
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

fn internal() -> Error {
    Error {
        code: "internal".into(),
        message: "Could not read a Postboard record.".into(),
        retryable: false,
    }
}
