//! Every page. Text from people passes through [`escape`].

use std::fmt::Write as _;

use super::{
    Note,
    copies::Entry,
    response,
    rusthost::app::{
        assets,
        http::{Content, Response},
        jobs::{Progress, State},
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
        &format!(
            r#"<h1>Notes</h1><p role="alert">{words}</p><a href="/notes">Return to Notes</a>"#
        ),
    )
}

fn button(action: &str, label: &str, token: &str) -> String {
    format!(
        r#"<form method="post" action="{action}">
        <input type="hidden" name="_token" value="{token}"><button>{label}</button></form>"#
    )
}

fn account_form(action: &str, title: &str, token: &str, password: &str) -> String {
    format!(
        r#"<form method="post" action="{action}">
        <h2>{title}</h2>
        <input type="hidden" name="_token" value="{token}">
        <label>Name <input name="name" autocomplete="username" maxlength="40" required></label>
        <label>Password <input name="password" type="password" autocomplete="{password}-password"
          minlength="10" required></label>
        <button>{title}</button></form>"#
    )
}

pub fn start(token: &str, open: bool) -> Result<Response, Error> {
    let sign_in = account_form("/session", "Sign in", token, "current");
    let register = if open {
        account_form("/account", "Create an account", token, "new")
    } else {
        String::from("<p>Registration is closed. Sign in with your existing account.</p>")
    };
    page(
        200,
        &format!(
            r#"<h1>Notes</h1><p>Keep notes and attachments in your own account.</p>
        <div class="accounts">{sign_in}{register}</div>"#
        ),
    )
}

fn navigation(token: &str) -> String {
    let sign_out = button("/session/end", "Sign out", token);
    format!(r#"<nav><a href="/notes">All notes</a>{sign_out}</nav>"#)
}

const PAGE_SIZE: usize = 25;

pub fn list(notes: &[(i64, String)], before: i64, token: &str) -> Result<Response, Error> {
    let mut out = navigation(token);
    out.push_str("<h1>Notes</h1>");
    let _ = write!(
        out,
        r#"<form method="post" action="/notes" enctype="multipart/form-data">
        <input type="hidden" name="_token" value="{token}">
        <label>New note <textarea name="text" required></textarea></label>
        <div class="actions"><label>Attachment <small>(optional)</small>
        <input type="file" name="file"></label>
        <button>Add note</button></div></form>
        <h2>Saved notes</h2>"#
    );
    if notes.is_empty() {
        out.push_str("<p>Your list is empty. Write a note above to get started.</p>");
    } else {
        out.push_str("<ul>");
        for (id, text) in notes.iter().take(PAGE_SIZE) {
            let _ = write!(
                out,
                r#"<li><a href="/notes/{id}">{}</a></li>"#,
                escape(text)
            );
        }
        out.push_str("</ul>");
    }
    if notes.len() > PAGE_SIZE
        && let Some((last, _)) = notes.get(PAGE_SIZE - 1)
    {
        let _ = write!(out, r#"<a href="/notes?before={last}">Older notes</a> "#);
    }
    if before != i64::MAX {
        out.push_str(r#"<a href="/notes">Latest notes</a>"#);
    }
    page(200, &out)
}

pub fn note(
    id: i64,
    note: &Note,
    history: &[Entry],
    before: i64,
    token: &str,
) -> Result<Response, Error> {
    let mut out = navigation(token);
    let _ = write!(
        out,
        r#"<h1>Note {id}</h1><form method="post" action="/notes/{id}">
        <input type="hidden" name="_token" value="{token}">
        <label>Note text <textarea name="text" required>
{}</textarea></label><button>Save changes</button></form>"#,
        escape(&note.text)
    );
    if note.file.is_some() {
        let name = note.file_name.as_deref().unwrap_or("file");
        let _ = write!(
            out,
            r#"<h2>Attachment</h2><p><a href="/notes/{id}/file" download>Download original ({})</a></p>
            <p>The optional text plugin makes an uppercase copy of a plain text file.
            <a href="/greeting">Check plugin (JSON)</a></p>"#,
            escape(name)
        );
        out.push_str(&button(
            &format!("/notes/{id}/copy"),
            "Copy in capitals",
            token,
        ));
        show_history(&mut out, id, history, before);
    }
    out.push_str("<details><summary>Delete note</summary><p>This also deletes its attachment and all copies.</p>");
    out.push_str(&button(
        &format!("/notes/{id}/delete"),
        "Delete permanently",
        token,
    ));
    out.push_str("</details>");
    page(200, &out)
}

fn show_history(out: &mut String, id: i64, history: &[Entry], before: i64) {
    out.push_str(r#"<h2 id="history">Copy history</h2>"#);
    if history.is_empty() {
        out.push_str("<p>No copies here yet. Your original stays available after copying.</p>");
    } else {
        out.push_str("<ul>");
        for entry in history.iter().take(PAGE_SIZE) {
            let attempt = entry.id;
            let state = entry.outcome.map_or("View progress", label);
            let _ = write!(
                out,
                r#"<li><div><a href="/notes/{id}/copy?attempt={attempt}">Copy {attempt} · {state}</a>
                <small>{} UTC</small></div>"#,
                escape(&entry.started)
            );
            if matches!(entry.outcome, Some(State::Succeeded)) {
                let _ = write!(
                    out,
                    r#"<a href="/notes/{id}/results/{attempt}" download>Download copy {attempt}</a>"#
                );
            }
            out.push_str("</li>");
        }
        out.push_str("</ul>");
    }
    if history.len() > PAGE_SIZE
        && let Some(last) = history.get(PAGE_SIZE - 1)
    {
        let _ = write!(
            out,
            r#"<a href="/notes/{id}?before={}#history">Older copies</a> "#,
            last.id
        );
    }
    if before != i64::MAX {
        let _ = write!(out, r#"<a href="/notes/{id}#history">Latest copies</a>"#);
    }
}

const fn label(state: State) -> &'static str {
    match state {
        State::Queued => "Queued",
        State::Running => "Running",
        State::Succeeded => "Succeeded",
        State::Failed => "Failed",
        State::Cancelled => "Cancelled",
    }
}

pub fn copy(
    id: i64,
    attempt: i64,
    state: State,
    progress: Option<&Progress>,
    token: &str,
) -> Result<Response, Error> {
    let mut out = navigation(token);
    let active = matches!(state, State::Queued | State::Running);
    let _ = write!(
        out,
        r#"<h1>Copy {attempt}</h1><p><a href="/notes/{id}#history">Note {id} and copy history</a></p>
        <section id="copy" data-active="{active}">
        <div id="reading" role="status"><h2>{}</h2>"#,
        label(state)
    );
    match state {
        State::Queued | State::Running => {
            if let Some(info) = progress {
                let _ = write!(out, "<p>{}</p>", escape(&info.stage));
            }
            if let Some(part) = progress.and_then(|info| info.fraction) {
                let _ = write!(out,
                    r#"<progress aria-label="Copy progress" value="{part}" max="1"></progress> {:.0}%"#, part * 100.0
                );
            } else {
                out.push_str(r#"<progress aria-label="Waiting for copy progress"></progress>"#);
            }
        }
        State::Succeeded => {
            let _ = write!(out, r#"<a href="/notes/{id}/results/{attempt}" download>Download uppercase copy</a>"#);
        }
        State::Failed => out.push_str("<p>No result was saved. Check the text plugin and available storage before retrying.</p>"),
        State::Cancelled => out.push_str("<p>No result was saved. Your original is unchanged.</p>"),
    }
    let (action, title) = if active {
        ("cancel", "Cancel copy")
    } else {
        ("retry", "Retry copy")
    };
    let _ = write!(
        out,
        r#"</div><div class="actions"><form method="post" action="/notes/{id}/copy/{action}">
        <input type="hidden" name="_token" value="{token}">
        <input type="hidden" name="attempt" value="{attempt}">
        <button>{title}</button></form>"#
    );
    if active {
        let _ = write!(
            out,
            r#"<a href="/notes/{id}/copy?attempt={attempt}">Refresh status</a>"#
        );
    }
    out.push_str("</div></section>");
    page(200, &out)
}
