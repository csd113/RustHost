//! The administration page of a real instance, asked like a browser and like
//! somebody who pretends to be one.

use std::{
    fs,
    io::{Read as _, Write as _},
    net::{TcpListener, TcpStream},
    time::Duration,
};

use serde_json::{Value, json};

use crate::support::{Field as _, Instance, Package, Scratch, TestResult};

struct Answer {
    status: u16,
    head: String,
    body: Value,
}

struct Browser {
    port: u16,
    host: String,
    origin: String,
    cookie: String,
    token: String,
}

impl Browser {
    fn new(scratch: &Scratch) -> Self {
        let host = format!("localhost:{}", scratch.admin_port());
        Self {
            port: scratch.admin_port(),
            origin: format!("http://{host}"),
            host,
            cookie: String::new(),
            token: String::new(),
        }
    }

    fn send(&self, method: &str, path: &str, kind: &str, body: &[u8]) -> TestResult<Answer> {
        let mut stream = TcpStream::connect(("127.0.0.1", self.port))?;
        stream.set_read_timeout(Some(Duration::from_secs(20)))?;
        write!(
            stream,
            "{method} {path} HTTP/1.1\r\nHost: {}\r\nOrigin: {}\r\nCookie: {}\r\n\
             X-RustHost-Token: {}\r\nContent-Type: {kind}\r\nContent-Length: {}\r\n\
             Connection: close\r\n\r\n",
            self.host,
            self.origin,
            self.cookie,
            self.token,
            body.len()
        )?;
        stream.write_all(body)?;
        let mut answer = String::new();
        stream.read_to_string(&mut answer)?;
        let (head, body) = answer.split_once("\r\n\r\n").ok_or("no answer")?;
        Ok(Answer {
            status: head.split(' ').nth(1).ok_or("no status")?.parse()?,
            head: head.to_owned(),
            body: serde_json::from_str(body).unwrap_or(Value::Null),
        })
    }

    fn get(&self, path: &str) -> TestResult<Answer> {
        self.send("GET", path, "application/json", b"")
    }

    fn post(&self, path: &str, body: &Value) -> TestResult<Answer> {
        self.send(
            "POST",
            path,
            "application/json",
            body.to_string().as_bytes(),
        )
    }

    fn sign_in(&mut self) -> TestResult {
        let login = json!({ "username": "admin", "password": "admin" });
        let answer = self.post("/api/sign-in", &login)?;
        assert_eq!(answer.status, 200, "{}", answer.body);
        let cookie = answer
            .head
            .lines()
            .find_map(|line| line.strip_prefix("set-cookie: "));
        let cookie = cookie.ok_or("no cookie")?;
        assert!(cookie.contains("; HttpOnly; SameSite=Strict"));
        cookie
            .split(';')
            .next()
            .ok_or("no cookie")?
            .clone_into(&mut self.cookie);
        answer.body.text("/token").clone_into(&mut self.token);
        Ok(())
    }

    /// Do an action and wait for its result.
    fn act(&self, action: &Value) -> TestResult<Value> {
        let mut answer = self.post("/api/actions", action)?;
        while answer.status == 200 && answer.body.pointer("/is_finished") == Some(&json!(false)) {
            std::thread::sleep(Duration::from_millis(100));
            let id = answer.body.pointer("/id").and_then(Value::as_u64);
            answer = self.get(&format!("/api/operations/{}", id.ok_or("no operation")?))?;
        }
        Ok(answer.body)
    }
}

/// Detects answers for guests, for pages of other sites and ports, and for
/// other servers of this computer that got the cookie; a cookie of another
/// server that hides the session; a way from the browser
/// to a file of this computer; and the page on the public site.
#[test]
fn only_its_own_page_with_a_session_gets_answers() -> TestResult {
    let scratch = Scratch::new("")?;
    let instance = Instance::start(&scratch)?;
    // Unlike the public site, it may start a moment later.
    scratch.wait_for(&["admin", "status"], |view| {
        view.text("/data/state") == "listening"
    })?;
    let mut browser = Browser::new(&scratch);
    let list = json!({ "type": "sources" });

    for path in ["/api/status", "/api/settings", "/api/operations/1"] {
        assert_eq!(browser.get(path)?.status, 401, "{path}");
    }
    assert_eq!(browser.post("/api/actions", &list)?.status, 401);
    assert_eq!(
        browser
            .send("POST", "/api/uploads", "application/octet-stream", b"x")?
            .status,
        401
    );

    browser.sign_in()?;
    assert_eq!(browser.get("/api/status")?.status, 200);
    assert!(browser.act(&list)?.pointer("/result/sources").is_some());

    // Another port of this host can add a cookie that browsers send first.
    let own = browser.cookie.clone();
    browser.cookie = format!("rusthost_admin=other; {own}");
    assert_eq!(browser.get("/api/status")?.status, 200);
    browser.cookie = own;

    let own = std::mem::take(&mut browser.token);
    assert_eq!(browser.get("/api/status")?.status, 403);
    assert_eq!(browser.post("/api/actions", &list)?.status, 403);
    browser.token = own;

    let own = browser.origin.clone();
    for origin in [
        format!("http://localhost:{}", scratch.port()),
        "null".to_owned(),
    ] {
        browser.origin = origin;
        assert_eq!(browser.post("/api/actions", &list)?.status, 403);
        assert_eq!(browser.post("/api/sign-in", &json!({}))?.status, 403);
    }
    browser.origin = own;

    let own = std::mem::replace(
        &mut browser.host,
        format!("evil.example:{}", scratch.admin_port()),
    );
    assert_eq!(browser.get("/")?.status, 421);
    assert_eq!(browser.get("/api/status")?.status, 421);
    browser.host = own;

    let secret = scratch.write("secret.rhp", "private")?;
    for action in [
        json!({ "type": "prepare", "data": { "file": secret } }),
        json!({ "type": "prepare-plugins", "data": { "wanted": [{ "file": secret }] } }),
        json!({ "type": "call", "data": {} }),
    ] {
        assert_eq!(
            browser.post("/api/actions", &action)?.status,
            400,
            "{action}"
        );
    }
    let found = json!({ "type": "prepare-found", "data": { "name": "../../../secret.rhp" } });
    assert!(browser.act(&found)?.pointer("/error/code").is_some());

    // The public site knows nothing of it.
    for path in ["/api/status", "/js/main.js"] {
        assert!(instance.get(path).is_err(), "{path}");
    }

    assert_eq!(browser.post("/api/sign-out", &json!({}))?.status, 200);
    assert_eq!(browser.get("/api/status")?.status, 401);
    Ok(())
}

/// Detects an upload that skips the checks of other installations, and a page
/// that depends on the plugin manager or on the site.
#[test]
fn a_file_from_the_browser_is_reviewed_like_any_other() -> TestResult {
    let scratch = Scratch::new("")?;
    let package = scratch.build(&Package::new("thing", "1.0.0", &["bops"]))?;
    let _instance = Instance::start(&scratch)?;
    scratch.wait_for(&["plugin", "list"], |_| true)?;
    scratch.wait_for(&["admin", "status"], |view| {
        view.text("/data/state") == "listening"
    })?;
    let mut browser = Browser::new(&scratch);
    browser.sign_in()?;

    let kind = "application/octet-stream";
    let sent = browser.send("POST", "/api/uploads", kind, &fs::read(&package)?)?;
    let prepare =
        json!({ "type": "prepare-upload", "data": { "upload": sent.body.text("/upload") } });
    let prepared = browser.act(&prepare)?;
    assert_eq!(
        prepared.pointer("/result/consents/0/0"),
        Some(&json!("unverified"))
    );
    let mut commit = json!({
        "type": "commit",
        "data": { "plan": prepared.text("/result/plan/id"), "enable": true, "accept": [] }
    });
    let refused = browser.act(&commit)?;
    let error = refused
        .pointer("/error")
        .or_else(|| refused.pointer("/result/0/error"));
    assert!(error.is_some_and(|error| !error.is_null()), "{refused}");
    assert_eq!(
        scratch
            .json(&["plugin", "list"])?
            .pointer("/data/plugins/0"),
        None
    );

    let prepared = browser.act(&prepare)?;
    if let Some(data) = commit.pointer_mut("/data") {
        *data = json!({ "plan": prepared.text("/result/plan/id"), "enable": true, "accept": ["unverified"] });
    }
    let installed = browser.act(&commit)?;
    assert_eq!(
        installed.pointer("/result/0/enabled"),
        Some(&json!(true)),
        "{installed}"
    );

    let damaged = browser.send("POST", "/api/uploads", kind, b"not a package")?;
    let prepare =
        json!({ "type": "prepare-upload", "data": { "upload": damaged.body.text("/upload") } });
    assert!(browser.act(&prepare)?.pointer("/error/message").is_some());
    Ok(())
}

/// Detects an administration page that takes the public site down with it.
#[test]
fn the_site_is_served_when_the_page_cannot_start() -> TestResult {
    let scratch = Scratch::new("")?;
    let _other = TcpListener::bind(("127.0.0.1", scratch.admin_port()))?;
    let instance = Instance::start(&scratch)?;
    let view = scratch.wait_for(&["admin", "status"], |view| {
        view.text("/data/state") == "failed"
    })?;
    assert!(view.pointer("/data/problem").is_some_and(Value::is_string));
    assert_eq!(instance.get("/index.html")?, "a page");
    Ok(())
}
