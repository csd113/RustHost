//! Every page. Text from people passes through [`escape`].

use std::fmt::Write as _;

use super::{
    Note, response,
    rusthost::app::{
        assets,
        http::{Content, Response},
        jobs::{JobStatus, State},
        types::Error,
    },
};

fn escape(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            c => out.push(c),
        }
    }
    out
}

fn page(status: u16, content: &str) -> Result<Response, Error> {
    let frame = assets::read("page.html")?;
    let page = String::from_utf8_lossy(&frame).replace("{{content}}", content);
    let body = Content::Bytes(page.into_bytes());
    Ok(response(status, "text/html; charset=utf-8", body))
}

pub fn problem(status: u16, words: &str) -> Result<Response, Error> {
    page(
        status,
        &format!("<p>{words}</p>\n<p><a href=\"/notes\">Notes</a></p>"),
    )
}

fn button(action: &str, label: &str, token: &str) -> String {
    format!(
        "<form method=\"post\" action=\"{action}\">\
         <input type=\"hidden\" name=\"_token\" value=\"{token}\"><button>{label}</button></form>\n"
    )
}

fn account_form(action: &str, title: &str, token: &str) -> String {
    format!(
        "<form method=\"post\" action=\"{action}\">\n<h2>{title}</h2>\n\
         <input type=\"hidden\" name=\"_token\" value=\"{token}\">\n\
         <label>Name <input name=\"name\" autocomplete=\"username\" required></label>\n\
         <label>Password <input name=\"password\" type=\"password\" required></label>\n\
         <button>{title}</button>\n</form>\n"
    )
}

pub fn start(token: &str) -> Result<Response, Error> {
    let sign_in = account_form("/session", "Sign in", token);
    let register = account_form("/account", "Create an account", token);
    page(200, &format!("<h1>Notes</h1>\n{sign_in}{register}"))
}

pub fn list(notes: &[(i64, String)], token: &str) -> Result<Response, Error> {
    let mut out = format!(
        "<h1>Notes</h1>\n<form method=\"post\" action=\"/notes\" enctype=\"multipart/form-data\">\n\
         <input type=\"hidden\" name=\"_token\" value=\"{token}\">\n\
         <label>Note <textarea name=\"text\" required></textarea></label>\n\
         <label>File <input type=\"file\" name=\"file\"></label>\n\
         <button>Add</button>\n</form>\n<ul>\n"
    );
    for (id, text) in notes {
        let start: String = text.chars().take(80).collect();
        // Writing to a string cannot fail.
        let _ = writeln!(
            out,
            "<li><a href=\"/notes/{id}\">{}</a></li>",
            escape(&start)
        );
    }
    out.push_str("</ul>\n");
    out.push_str(&button("/session/end", "Sign out", token));
    page(200, &out)
}

pub fn note(id: i64, note: &Note, token: &str) -> Result<Response, Error> {
    let mut out = format!(
        "<h1>Note {id}</h1>\n<form method=\"post\" action=\"/notes/{id}\">\n\
         <input type=\"hidden\" name=\"_token\" value=\"{token}\">\n\
         <label>Note <textarea name=\"text\" required>\n{}</textarea></label>\n\
         <button>Save</button>\n</form>\n",
        escape(&note.text)
    );
    if note.file.is_some() {
        let name = note.file_name.as_deref().unwrap_or("file");
        let _ = writeln!(
            out,
            "<p><a href=\"/notes/{id}/file\">{}</a></p>",
            escape(name)
        );
        out.push_str(&button(
            &format!("/notes/{id}/copy"),
            "Copy in capitals",
            token,
        ));
    }
    out.push_str(&button(&format!("/notes/{id}/delete"), "Delete", token));
    out.push_str("<p><a href=\"/notes\">All notes</a></p>");
    page(200, &out)
}

pub fn copy(id: i64, note: &Note, status: &JobStatus, token: &str) -> Result<Response, Error> {
    let state = match status.state {
        State::Queued => "waiting",
        State::Running => "running",
        State::Succeeded => "finished",
        State::Failed => "failed",
        State::Cancelled => "cancelled",
    };
    let mut out = format!("<h1>Copy for note {id}</h1>\n<p>State: {state}</p>\n");
    if let Some(progress) = &status.progress {
        let part = progress
            .fraction
            .map_or_else(String::new, |part| format!(" {:.0}%", part * 100.0));
        let _ = writeln!(out, "<p>{}{part}</p>", escape(&progress.stage));
    }
    if let Some(error) = &status.error {
        let _ = writeln!(out, "<p>{}</p>", escape(&error.message));
    }
    if let Some(result) = &note.copy_result {
        let _ = writeln!(out, "<p>Stored: {}</p>", escape(result));
    }
    let action = if matches!(status.state, State::Queued | State::Running) {
        ("cancel", "Cancel")
    } else {
        ("retry", "Copy again")
    };
    out.push_str(&button(
        &format!("/notes/{id}/copy/{}", action.0),
        action.1,
        token,
    ));
    let _ = writeln!(out, "<p><a href=\"/notes/{id}\">Back to the note</a></p>");
    page(200, &out)
}
