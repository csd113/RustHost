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

#[path = "storage.rs"]
mod storage;

use crate::bindings::{
    Guest,
    rusthost::app::{
        database::{self, Value},
        http::{Content, Form, Request, Response},
        jobs::{self, State},
        sessions,
        types::{Error, Field},
    },
};
use serde::Deserialize;
use serde_json::{Value as Json, json};

const REGISTRY: &str = include_str!("operations.json");

#[derive(Deserialize)]
struct Plugin {
    operations: Vec<Operation>,
}

#[derive(Deserialize)]
struct Operation {
    id: String,
    name: String,
    input: Option<String>,
    slot: Option<String>,
    options: Json,
    confirm: Option<String>,
    #[serde(default)]
    immediate: bool,
}

pub struct App;

impl Guest for App {
    fn handle(request: Request) -> Result<Response, Error> {
        Ok(answer(&request).unwrap_or_else(|error| {
            let status = match error.code.as_str() {
                "invalid-arguments" | "unsupported-input" => 422,
                "not-found" => 404,
                "queue-full" | "rate-limit" => 429,
                "limit-exceeded" => 413,
                "session-changed" => 409,
                "internal" => 500,
                _ => 503,
            };
            json_response(status, &json!({"code":error.code}))
        }))
    }

    fn run_task(name: String, payload: String) -> Result<(), Error> {
        storage::task(&name, &payload)
    }
}

fn error(code: &str) -> Error {
    Error {
        code: code.into(),
        message: "Playground request failed".into(),
        retryable: false,
    }
}

fn field<'a>(fields: &'a [Field], name: &str) -> Result<&'a str, Error> {
    let mut items = fields.iter().filter(|item| item.name == name);
    match (items.next(), items.next()) {
        (Some(item), None) => Ok(&item.value),
        _ => Err(error("invalid-arguments")),
    }
}

fn text(value: &str) -> Value {
    Value::Text(value.to_owned())
}

fn header(name: &str, value: &str) -> Field {
    Field {
        name: name.into(),
        value: value.into(),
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

fn json_response(status: u16, data: &Json) -> Response {
    response(
        status,
        "application/json",
        Content::Bytes(data.to_string().into_bytes()),
    )
}

fn operation(name: &str) -> Result<Operation, Error> {
    serde_json::from_str::<Vec<Plugin>>(REGISTRY)
        .map_err(|_invalid| error("internal"))?
        .into_iter()
        .flat_map(|plugin| plugin.operations)
        .find(|op| op.name == name)
        .ok_or_else(|| error("invalid-arguments"))
}

fn answer(request: &Request) -> Result<Response, Error> {
    let token = sessions::form_token()?;
    if request.route == "session" {
        return Ok(json_response(
            200,
            &json!({"token":token, "registry":REGISTRY}),
        ));
    }
    if request.method == "POST" && field(&request.headers, "x-csrf-token")? != token {
        return Err(error("session-changed"));
    }
    // A stable 128-bit tag of the anonymous session. Never store the full
    // form token or take an owner from the route or form.
    let owner = token.get(..32).ok_or_else(|| error("internal"))?;
    if request.route == "run" {
        return start(owner, &request.body.form()?);
    }
    let id = field(&request.params, "id")?
        .parse::<i64>()
        .map_err(|_invalid| error("not-found"))?;
    let row = database::query(
        "SELECT job, operation, stress FROM runs WHERE id = ?1 AND owner = ?2",
        &[Value::Integer(id), text(owner)],
    )?;
    let Some([Value::Text(job), Value::Text(name), Value::Integer(stress)]) =
        row.rows.first().map(Vec::as_slice)
    else {
        return Err(error("not-found"));
    };
    if request.route == "cancel" {
        jobs::cancel(job)?;
    }
    let status = jobs::status(job)?;
    if request.route == "output" {
        if *stress != 0 || status.state != State::Succeeded {
            return Err(error("not-found"));
        }
        let output = output(&operation(name)?, &status)?.ok_or_else(|| error("not-found"))?;
        return Ok(response(
            200,
            &output.media_type,
            Content::File(output.file.clone()),
        ));
    }
    let data = match status.state {
        State::Queued => json!({"state":"queued"}),
        State::Running => {
            json!({"state":"running","stage":status.progress.as_ref().map(|p| &p.stage),
            "fraction":status.progress.as_ref().and_then(|p| p.fraction)})
        }
        State::Failed => json!({"state":"failed","code":status.error.map(|e| e.code)}),
        State::Cancelled => json!({"state":"cancelled"}),
        State::Succeeded => {
            let file = output(&operation(name)?, &status)?
                .map(|f| json!({"type":f.media_type, "bytes":f.size}));
            let result = result_json(
                status
                    .result_json
                    .as_deref()
                    .ok_or_else(|| error("invalid-result"))?,
            )?;
            json!({"state":"succeeded","result":result,"file":file})
        }
    };
    Ok(json_response(200, &data))
}

fn result_json(raw: &str) -> Result<Json, Error> {
    serde_json::from_str(raw).map_err(|_invalid| error("invalid-result"))
}

fn output<'a>(
    op: &Operation,
    status: &'a jobs::JobStatus,
) -> Result<Option<&'a jobs::Output>, Error> {
    let (slot, file) = match (op.slot.as_deref(), status.outputs.as_slice()) {
        (None, []) => return Ok(None),
        (Some(slot), [file]) if file.slot == slot => (slot, file),
        _ => return Err(error("invalid-result")),
    };
    match (slot, file.media_type.as_str()) {
        ("image", "image/png" | "image/webp" | "image/jpeg")
        | (
            "media",
            "video/webm" | "video/mp4" | "audio/ogg" | "audio/mpeg" | "audio/mp4" | "audio/flac"
            | "audio/wav",
        )
        | ("images", "image/png")
        | ("html", "text/html")
        | ("pdf", "application/pdf")
        | ("text", "text/plain") => Ok(Some(file)),
        _ => Err(error("invalid-result")),
    }
}

fn start(owner: &str, form: &Form) -> Result<Response, Error> {
    let op = operation(field(&form.fields, "operation")?)?;
    let args = op
        .options
        .get(field(&form.fields, "option")?)
        .ok_or_else(|| error("invalid-arguments"))?
        .to_string();
    let stress = match field(&form.fields, "mode")? {
        "single" => false,
        "stress" if op.confirm.is_none() => true,
        _ => return Err(error("invalid-arguments")),
    };
    if op.confirm.is_some() && field(&form.fields, "confirm")? != op.id {
        return Err(error("invalid-arguments"));
    }
    let inputs = match (&op.input, form.files.as_slice()) {
        (None, []) => Vec::new(),
        (Some(_), [file]) if file.field == "source" && file.size > 0 => {
            let max_mib = if stress { 1 } else { 16 };
            if file.size > max_mib * 1024 * 1024 {
                return Err(error("limit-exceeded"));
            }
            vec![jobs::Input {
                slot: "source".into(),
                file: file.file.clone(),
            }]
        }
        _ => return Err(error("invalid-arguments")),
    };
    if !sessions::allow(&op.id, 24, 60)? {
        return Err(error("rate-limit"));
    }
    if op.immediate {
        let result = result_json(&jobs::call(&op.id, &args)?)?;
        return Ok(json_response(
            200,
            &json!({"state":"succeeded", "result":result}),
        ));
    }
    let id = storage::submit(owner, &op, &args, &inputs, stress)?;
    Ok(json_response(202, &json!({"id":id.to_string()})))
}
