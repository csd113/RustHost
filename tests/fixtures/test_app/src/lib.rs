//! An application that misbehaves on request. Each path names one deed, and the
//! answer says what the host did about it.

use std::{arch::wasm32, fmt::Write as _};

use rusthost::app::{
    database::{self, Value},
    files,
    http::{Content, Request, Response},
    jobs, log, sessions,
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

struct App;

bindings::export!(App with_types_in bindings);

impl Guest for App {
    fn handle(request: Request) -> Result<Response, Error> {
        if request.method == "CHECK" && request.route == "blocked" {
            // A real application handle would let this candidate queue a task
            // before the operator's deployment was committed.
            jobs::start_task("act", r#""log""#)
                .err()
                .ok_or_else(|| Error {
                    code: "unexpected".to_owned(),
                    message: "started a job".to_owned(),
                    retryable: false,
                })?;
            act("loop", "")?;
        }
        let what = request.params.first().map_or("", |param| &param.value);
        let mut headers = Vec::new();
        let text = match what {
            "cookie" => {
                headers.push(field("set-cookie", "rusthost_app=stolen; Path=/"));
                "a cookie".to_owned()
            }
            // Browsers send this one back as if it had the name in its value.
            "nameless" => {
                headers.push(field("set-cookie", "=rusthost_app=stolen; Path=/"));
                "a cookie".to_owned()
            }
            // A slow visitor would keep the only writer.
            "form-held" => {
                let transaction = database::begin()?;
                let form = request.body.form()?;
                transaction.commit()?;
                format!("{} files", form.files.len())
            }
            "headers" => {
                let mut lines = String::new();
                for header in &request.headers {
                    let _ = writeln!(lines, "{}: {}", header.name, header.value);
                }
                lines
            }
            "form" => {
                let form = request.body.form()?;
                let sizes: Vec<_> = form.files.iter().map(|file| file.size).collect();
                format!("{} fields, files {sizes:?}", form.fields.len())
            }
            "read-first" => {
                let zero = request.body.read(0)?;
                let first = request.body.read(1)?;
                format!("{zero:?} {first:?} {}", outcome(request.body.form()))
            }
            "form-first" => {
                let form = request.body.form()?;
                let raw = outcome(request.body.read(1));
                format!(
                    "{} {raw} {}",
                    form.fields.len(),
                    outcome(request.body.form())
                )
            }
            "form-delete" => keep_and_delete(&request)?,
            "form-trap" => {
                let _form = request.body.form()?;
                // Trap before the guest can release any uploads.
                wasm32::unreachable()
            }
            // The file is recorded in a transaction that is never committed.
            "form-dropped" => {
                let form = request.body.form()?;
                let transaction = database::begin()?;
                for file in &form.files {
                    transaction.keep_file(&file.file)?;
                }
                "dropped".to_owned()
            }
            "form-kept" => {
                let form = request.body.form()?;
                let file = form.files.first().map(|file| file.file.clone());
                let file = file.unwrap_or_default();
                files::keep(&file)?;
                file
            }
            "file" => {
                let id = query(&request, "id");
                return Ok(Response {
                    status: 200,
                    headers,
                    content: Content::File(id),
                });
            }
            "large" => "x".repeat(17 * 1024 * 1024),
            "job" => {
                let form = request.body.form()?;
                let inputs: Vec<_> = form
                    .files
                    .iter()
                    .map(|file| jobs::Input {
                        slot: "source".to_owned(),
                        file: file.file.clone(),
                    })
                    .collect();
                let operation = query(&request, "operation");
                jobs::start(&operation, &query(&request, "args"), &inputs, None)?
            }
            "task" => jobs::start_task("act", &format!("\"{}\"", query(&request, "do")))?,
            "status" => describe(&jobs::status(&query(&request, "id"))?),
            "cancel" => {
                jobs::cancel(&query(&request, "id"))?;
                "cancelled".to_owned()
            }
            "retry" => jobs::retry(&query(&request, "id"))?,
            what => act(what, &query(&request, "text"))?,
        };
        headers.push(field("content-type", "text/plain"));
        Ok(Response {
            status: 200,
            headers,
            content: Content::Bytes(text.into_bytes()),
        })
    }

    fn run_task(name: String, payload: String) -> Result<(), Error> {
        if name == "tick" {
            act("mark", "tick")?;
            // A run that is still busy when its next turn comes.
            return if count("slow")? == "0" {
                Ok(())
            } else {
                stall()
            };
        }
        act(payload.trim_matches('"'), "task").map(drop)
    }
}

fn outcome<T>(result: Result<T, Error>) -> String {
    result
        .err()
        .map_or_else(|| "ok".to_owned(), |error| error.code)
}

fn keep_and_delete(request: &Request) -> Result<String, Error> {
    let form = request.body.form()?;
    let id = form.files.first().map_or("", |file| file.file.as_str());
    files::keep(id)?;
    let transaction = database::begin()?;
    transaction.keep_file(id)?;
    transaction.commit()?;
    let ended = outcome(transaction.keep_file(id));
    files::delete(id)?;
    let deleted = outcome(files::keep(id));
    let fresh = database::begin()?;
    Ok(format!(
        "{ended} {deleted} {}",
        outcome(fresh.keep_file(id))
    ))
}

/// What a request and a task can both do.
fn act(what: &str, text: &str) -> Result<String, Error> {
    match what {
        "ok" => {}
        "loop" => loop {
            std::hint::spin_loop();
        },
        "trap" => wasm32::unreachable(),
        "memory" => {
            let mut kept = Vec::new();
            loop {
                kept.push(vec![1_u8; 1024 * 1024]);
                // Keep the allocations live even in the optimized component.
                std::hint::black_box(kept.as_slice());
            }
        }
        "error" => {
            return Err(Error {
                code: "invalid-arguments".to_owned(),
                message: "refused on purpose".to_owned(),
                retryable: false,
            });
        }
        "mark" => {
            let sql = "INSERT INTO marks VALUES (?1)";
            database::execute(sql, &[Value::Text(text.to_owned())])?;
        }
        "count" => return count(text),
        // Waits in the host, with the only writer in hand.
        "wait" => {
            let transaction = database::begin()?;
            transaction.execute("INSERT INTO marks VALUES ('wait')", &[])?;
            stall()?;
            transaction.commit()?;
        }
        "nap" => stall()?,
        "half" => {
            let transaction = database::begin()?;
            transaction.execute("INSERT INTO marks VALUES ('half')", &[])?;
            // The host must roll back even if the guest never unwinds.
            wasm32::unreachable()
        }
        "sql" => {
            let rows = database::query(text, &[])?.rows;
            return Ok(format!("{} rows", rows.len()));
        }
        "write-sql" => {
            let transaction = database::begin()?;
            let result = transaction.execute(text, &[]);
            transaction.commit()?;
            return result.map(|count| format!("{count} changed"));
        }
        "query-sql" => {
            let transaction = database::begin()?;
            transaction.query(text, &[])?;
            transaction.commit()?;
        }
        "call" => return jobs::call(text, r#"{"count":2}"#),
        "log" => {
            for _ in 0..text.len() {
                log::write(log::Level::Info, &"y".repeat(1024));
            }
        }
        "subject" => return Ok(sessions::current()?.unwrap_or_default()),
        "sign-in" => sessions::create(text)?,
        "sign-out" => sessions::revoke()?,
        "token" => return sessions::form_token(),
        _ => return Ok("unknown".to_owned()),
    }
    Ok("done".to_owned())
}

/// Wait in the host until a plugin answers, which takes ten minutes.
fn stall() -> Result<(), Error> {
    jobs::call("thing.stall", r#"{"count":30000}"#).map(drop)
}

fn count(name: &str) -> Result<String, Error> {
    let sql = "SELECT count(*) FROM marks WHERE name = ?1";
    let found = database::query(sql, &[Value::Text(name.to_owned())])?;
    Ok(match found.rows.first().and_then(|row| row.first()) {
        Some(Value::Integer(count)) => count.to_string(),
        _ => String::new(),
    })
}

fn describe(status: &jobs::JobStatus) -> String {
    let state = match status.state {
        jobs::State::Queued => "queued",
        jobs::State::Running => "running",
        jobs::State::Succeeded => "succeeded",
        jobs::State::Failed => "failed",
        jobs::State::Cancelled => "cancelled",
    };
    let code = status.error.as_ref().map_or("", |error| &error.code);
    let progress = status.progress.as_ref().and_then(|now| now.fraction);
    let output = status.outputs.first().map_or("", |output| &output.file);
    format!("{state}|{code}|{}|{output}", progress.unwrap_or_default())
}

fn field(name: &str, value: &str) -> Field {
    Field {
        name: name.to_owned(),
        value: value.to_owned(),
    }
}

fn query(request: &Request, name: &str) -> String {
    let found = request.query.iter().find(|field| field.name == name);
    found.map_or_else(String::new, |field| field.value.clone())
}
