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

// The admin listener can start a moment after the public site.
fn wait_for_admin(scratch: &Scratch) -> TestResult {
    scratch.wait_for(&["admin", "status"], |view| {
        view.text("/data/state") == "listening"
    })?;
    Ok(())
}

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

    fn signed_in(scratch: &Scratch) -> TestResult<Self> {
        let mut browser = Self::new(scratch);
        browser.sign_in()?;
        Ok(browser)
    }

    fn send(&self, method: &str, path: &str, kind: &str, body: &[u8]) -> TestResult<Answer> {
        let mut stream = TcpStream::connect(("127.0.0.1", self.port))?;
        stream.set_read_timeout(Some(Duration::from_secs(20)))?;
        // In one piece, as a refusal can arrive before a body that comes later.
        let mut request = Vec::new();
        write!(
            request,
            "{method} {path} HTTP/1.1\r\nHost: {}\r\nOrigin: {}\r\nCookie: {}\r\n\
             X-RustHost-Token: {}\r\nContent-Type: {kind}\r\nContent-Length: {}\r\n\
             Connection: close\r\n\r\n",
            self.host,
            self.origin,
            self.cookie,
            self.token,
            body.len()
        )?;
        request.extend_from_slice(body);
        stream.write_all(&request)?;
        let mut answer = Vec::new();
        stream.read_to_end(&mut answer)?;
        let answer = String::from_utf8_lossy(&answer);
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

pub fn request_counter(server: &Scratch) -> TestResult<impl Fn() -> TestResult<u64> + use<>> {
    let observer = Browser::signed_in(server)?;
    Ok(move || {
        observer
            .get("/api/status")?
            .body
            .pointer("/requests")
            .and_then(Value::as_u64)
            .ok_or_else(|| "no request count".into())
    })
}

/// Detects answers for guests, for pages of other sites and ports, and for
/// other servers of this computer that got the cookie; a cookie of another
/// server that hides the session; a way from the browser
/// to a file of this computer; and the page on the public site.
#[test]
fn only_its_own_page_with_a_session_gets_answers() -> TestResult {
    let scratch = Scratch::new("")?;
    let instance = Instance::start(&scratch)?;
    wait_for_admin(&scratch)?;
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
    let (name, _) = own.split_once('=').ok_or("no cookie")?;
    browser.cookie = format!("{name}=other; {own}");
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
        json!({ "type": "backup-inspect", "data": { "archive": "../private.tar" } }),
        json!({ "type": "backup-create", "data": { "include": ["settings"] } }),
        json!({ "type": "backup-preview", "data": { "archive": "site.tar", "confirm": "skip" } }),
        json!({ "type": "backup-restore", "data": { "review": "old", "approval": "", "archive": "other.tar" } }),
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
    for path in ["/api/status", "/js/main.js", "/js/backup.js"] {
        assert!(instance.get(path).is_err(), "{path}");
    }

    assert_eq!(browser.post("/api/sign-out", &json!({}))?.status, 200);
    assert_eq!(browser.get("/api/status")?.status, 401);
    Ok(())
}

/// Detects an installation, removal or deletion that the page allows without its
/// review or without the password for exactly that; an approval that another
/// session can use; and a builder that reaches folders nobody allowed.
#[test]
fn packages_go_through_review_and_a_fresh_password() -> TestResult {
    let scratch = Scratch::new("")?;
    let apps = scratch.path("apps");
    let settings = scratch.read("data/settings.toml")?;
    let allowed = format!("{settings}\n[packages]\nbuild_folders = [{apps:?}]\n");
    scratch.write("data/settings.toml", &allowed)?;
    fs::remove_file(scratch.path("data/site/index.html"))?;
    let manifest = "format = 1\nid = \"pages\"\nname = \"Pages\"\nversion = \"1.0.0\"\n";
    for folder in ["apps/pages", "private/pages"] {
        scratch.write(&format!("{folder}/app.toml"), manifest)?;
        scratch.write(&format!("{folder}/public/index.html"), "the pages")?;
    }
    let instance = Instance::start(&scratch)?;
    wait_for_admin(&scratch)?;
    let (mut browser, mut other) = (Browser::new(&scratch), Browser::new(&scratch));
    let password = json!({ "password": "admin",
        "action": { "action": "remove-app", "app": "pages" } });
    assert_eq!(browser.post("/api/authorize", &password)?.status, 401);
    browser.sign_in()?;
    other.sign_in()?;

    let folders = browser.act(&json!({ "type": "build-folders" }))?;
    assert_eq!(
        folders.pointer("/result/names"),
        Some(&json!(["apps/pages"]))
    );
    for name in [
        "private/pages",
        "../private/pages",
        &scratch.path("private/pages"),
    ] {
        let built = browser.act(&json!({ "type": "build-app", "data": name }))?;
        assert_eq!(built.text("/error/code"), "not-found", "{built}");
    }
    let built = browser.act(&json!({ "type": "build-app", "data": "apps/pages" }))?;
    assert_eq!(built.text("/result/name"), "pages-1.0.0.rha", "{built}");
    assert!(!built.to_string().contains(&apps), "{built}");
    let file = built.text("/result/file");
    let part = format!("/api/downloads/{file}/0");
    let sent = browser.get(&part)?;
    let length = format!("content-length: {}", built.text("/result/bytes"));
    assert!(
        sent.status == 200 && sent.head.contains(&length),
        "{}",
        sent.head
    );
    let token = std::mem::take(&mut browser.token);
    assert_eq!(browser.get(&part)?.status, 403);
    browser.token = token;
    assert!(instance.get(&part).is_err());

    let wrong = browser.send("POST", "/api/uploads/app", "application/octet-stream", b"x")?;
    let wrong = json!({ "type": "prepare-app",
        "data": { "upload": wrong.body.text("/upload"), "kind": "install" } });
    assert_eq!(browser.act(&wrong)?.text("/error/code"), "package-invalid");
    let prepare = json!({ "type": "prepare-app", "data": { "upload": file, "kind": "install" } });
    let plan = browser.act(&prepare)?.text("/result/plan/plan");
    assert!(instance.get("/").is_err(), "nobody has approved it");
    let approve = json!({ "type": "approve-app", "data": { "plan": plan, "without": [] } });
    browser.act(&approve)?;
    assert_eq!(instance.get("/")?, "the pages");

    // Only its removal ends it, and nothing makes its private files public.
    for publish_files in [false, true] {
        let cancel = json!({ "type": "cancel-app", "data": { "publish_files": publish_files } });
        assert_eq!(browser.act(&cancel)?.text("/error/code"), "not-approved");
    }
    assert_eq!(instance.get("/")?, "the pages");
    assert!(instance.get("/app.toml").is_err());

    let remove = |browser: &Browser, approval: &str| {
        browser.post(
            "/api/actions",
            &json!({ "type": "remove-app", "data": { "id": "pages", "approval": approval } }),
        )
    };
    assert_eq!(remove(&browser, "")?.status, 400);
    let guess = json!({ "password": "wrong",
        "action": { "action": "remove-app", "app": "pages" } });
    assert_eq!(browser.post("/api/authorize", &guess)?.status, 403);
    let approval = browser
        .post("/api/authorize", &password)?
        .body
        .text("/approval");
    assert_eq!(remove(&other, &approval)?.status, 400);
    assert_eq!(instance.get("/")?, "the pages");
    let removed = remove(&browser, &approval)?.body;
    assert_eq!(removed.pointer("/error"), Some(&Value::Null), "{removed}");
    assert_ne!(instance.get("/")?, "the pages");
    assert_eq!(remove(&browser, &approval)?.status, 400, "it was used");
    // The page itself was up all the time.
    assert_eq!(browser.get("/api/status")?.status, 200);

    // Guessing ends, also with a session.
    let mut last = 0;
    for _ in 0..30 {
        last = browser.post("/api/authorize", &guess)?.status;
    }
    assert_eq!(last, 429);
    Ok(())
}

/// Detects two instances on one computer that sign each other out: a browser
/// keeps one set of cookies for all of its ports.
#[test]
fn two_instances_have_sessions_of_their_own() -> TestResult {
    let scratches = [Scratch::new("")?, Scratch::new("")?];
    let [one, other] = &scratches;
    let _instances = [Instance::start(one)?, Instance::start(other)?];
    let mut browsers = Vec::new();
    for scratch in &scratches {
        wait_for_admin(scratch)?;
        browsers.push(Browser::signed_in(scratch)?);
    }
    let jar: Vec<String> = browsers
        .iter()
        .map(|browser| browser.cookie.clone())
        .collect();
    let names: Vec<_> = jar.iter().map(|cookie| cookie.split('=').next()).collect();
    assert_ne!(names.first(), names.last());
    for browser in &mut browsers {
        browser.cookie = jar.join("; ");
        assert_eq!(browser.get("/api/status")?.status, 200);
    }
    let [first, second] = &browsers[..] else {
        return Err("two browsers".into());
    };
    // The cookie of the other one is of no use here.
    let crossed = Browser {
        port: first.port,
        host: first.host.clone(),
        origin: first.origin.clone(),
        cookie: jar.join("; "),
        token: second.token.clone(),
    };
    assert_eq!(crossed.get("/api/status")?.status, 403);
    let ended = first.post("/api/sign-out", &json!({}))?;
    let cleared = ended.head.lines().find_map(|line| {
        let cookie = line.strip_prefix("set-cookie: ")?;
        cookie
            .contains("Max-Age=0")
            .then(|| cookie.split('=').next())
    });
    assert_eq!(cleared.as_ref(), names.first());
    assert_eq!(first.get("/api/status")?.status, 401);
    assert_eq!(second.get("/api/status")?.status, 200);
    Ok(())
}

/// Detects a setting that the page shows with another value than the saved one,
/// a job that a second click runs twice, and a running job that keeps the page
/// from showing or stopping it.
#[test]
fn settings_are_exact_and_a_long_job_can_be_seen_and_stopped() -> TestResult {
    let scratch = Scratch::new("")?;
    let package = Package::new("thing", "1.0.0", &["work"]).longest_greeting(500);
    let package = scratch.build(&package)?;
    let _instance = Instance::start(&scratch)?;
    scratch.ok(&crate::install_all(&[&package]))?;
    wait_for_admin(&scratch)?;
    let browser = Browser::signed_in(&scratch)?;

    let home = std::env::home_dir().ok_or("no home folder")?;
    let home = home.display();
    for value in [
        format!("{home}/media"),
        format!("{home}2/media"),
        scratch.path("data/site"),
    ] {
        let change = json!({ "type": "change-settings", "data": {
            "id": "thing", "check_only": false,
            "changes": [{ "set": { "key": "greeting", "value": value } }],
        } });
        let saved = browser.act(&change)?;
        assert_eq!(saved.pointer("/error"), Some(&Value::Null), "{saved}");
        let settings = browser.act(&json!({ "type": "settings", "data": "thing" }))?;
        let shown = settings
            .list("/result")
            .into_iter()
            .find(|setting| setting.text("/key") == "greeting")
            .ok_or("no setting")?;
        assert_eq!(shown.text("/value"), value);
        assert_eq!(shown.text("/default"), "hello");
    }

    let running = || {
        let jobs = scratch.wait_for(&["job", "list"], |jobs| {
            jobs.list("/data")
                .iter()
                .any(|job| job.text("/state") == "running")
        })?;
        let jobs = jobs.list("/data");
        let job = jobs.iter().find(|job| job.text("/state") == "running");
        TestResult::Ok(job.and_then(|job| job.pointer("/id")).cloned())
    };
    let cancel = |job: &Option<Value>| browser.act(&json!({ "type": "cancel-job", "data": job }));
    let call = scratch.spawn(&["plugin", "call", "thing.work", "--args", "{\"count\":3000}"])?;
    let first = running()?;
    cancel(&first)?;
    call.wait_with_output()?;

    let retry = json!({ "type": "retry-job", "data": first });
    let started = browser.post("/api/actions", &retry)?.body;
    assert_eq!(started.pointer("/is_finished"), Some(&json!(false)));
    let second = running()?;
    assert_ne!(second, first);
    assert_eq!(browser.post("/api/actions", &retry)?.status, 400);
    let status = browser.get("/api/status")?.body;
    let found = status.list("/operations");
    let ids: Vec<_> = found
        .iter()
        .filter(|known| known.pointer("/is_finished") == Some(&json!(false)))
        .map(|known| known.pointer("/id"))
        .collect();
    assert_eq!(ids, [started.pointer("/id")]);
    cancel(&second)?;
    let id = started.text("/id");
    let mut ended = browser.get(&format!("/api/operations/{id}"))?.body;
    while ended.pointer("/is_finished") == Some(&json!(false)) {
        std::thread::sleep(Duration::from_millis(100));
        ended = browser.get(&format!("/api/operations/{id}"))?.body;
    }
    assert_eq!(ended.text("/error/code"), "cancelled");
    assert_eq!(scratch.json(&["job", "list"])?.list("/data").len(), 2);
    Ok(())
}

/// Detects an upload that skips the checks of other installations, that cannot
/// be reviewed again after a refused installation, or that stays on the disk
/// after a successful one.
#[test]
fn a_file_from_the_browser_is_reviewed_like_any_other() -> TestResult {
    let scratch = Scratch::new("")?;
    let package = scratch.build(&Package::new("thing", "1.0.0", &["bops"]))?;
    let _instance = Instance::start(&scratch)?;
    wait_for_admin(&scratch)?;
    let browser = Browser::signed_in(&scratch)?;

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
    assert_eq!(
        fs::read_dir(scratch.path("data/runtime/admin/uploads"))?.count(),
        0
    );

    // A key that somebody typed wrongly needs a reason, not "bad request".
    let source = json!({
        "type": "add-source",
        "data": { "name": null, "location": "owner/repository", "key": "RWtyped" }
    });
    let refused = browser.act(&source)?;
    assert!(
        refused.text("/error/message").contains("56 characters"),
        "{refused}"
    );

    let damaged = browser.send("POST", "/api/uploads", kind, b"not a package")?;
    let prepare =
        json!({ "type": "prepare-upload", "data": { "upload": damaged.body.text("/upload") } });
    assert!(browser.act(&prepare)?.pointer("/error/message").is_some());
    Ok(())
}

/// Detects a page that calls a site healthy while visitors get only errors.
#[test]
fn a_missing_site_folder_is_shown() -> TestResult {
    let scratch = Scratch::new("")?;
    let instance = Instance::start(&scratch)?;
    wait_for_admin(&scratch)?;
    let browser = Browser::signed_in(&scratch)?;
    fs::remove_dir_all(scratch.path("data/site"))?;
    assert!(instance.get("/index.html").is_err());
    let is_shown = |status: &Value| {
        let warnings = status.pointer("/warnings").and_then(Value::as_array);
        warnings.is_some_and(|all| {
            all.iter()
                .any(|warning| warning.text("/section") == "application")
        })
    };
    let mut status = browser.get("/api/status")?.body;
    for _ in 0..50 {
        if is_shown(&status) {
            return Ok(());
        }
        std::thread::sleep(Duration::from_millis(200));
        status = browser.get("/api/status")?.body;
    }
    Err(format!("no warning: {status}").into())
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

/// A local preview must not act on a cached URL, even when a signed
/// dependency is missing. Measure the actual HTTPS server's request counter.
#[test]
fn local_files_never_download_cached_dependencies() -> TestResult {
    use crate::support::{catalogue_host, sign};
    let host = catalogue_host()?;
    let scratch = Scratch::new("")?.trusting(&host);
    let key = scratch.key("publisher.key")?;
    let helper = scratch.build(&Package::new("helper", "0.1.0", &["bops"]))?;
    let main =
        scratch.build(&Package::new("caller", "0.1.0", &["relay"]).needs("helper", &["bops"]))?;
    host.publish(&helper, 1, &key)?;
    sign(&helper, &key)?;
    sign(&main, &key)?;
    scratch.ok(&[
        "source",
        "add",
        &host.url(),
        "--name",
        "test",
        "--key",
        &key.public,
        "--yes",
    ])?;
    let requests = request_counter(host.server())?;
    let initial = requests()?;
    scratch.ok(&["plugin", "check-updates", "--source", "test"])?;
    let warm = requests()?;
    assert_eq!(warm, initial + 2);
    let _instance = Instance::start(&scratch)?;
    let browser = Browser::signed_in(&scratch)?;
    let upload = browser.send(
        "POST",
        "/api/uploads",
        "application/octet-stream",
        &fs::read(&main)?,
    )?;
    let shown = browser
        .act(&json!({"type":"prepare-upload","data":{"upload":upload.body.text("/upload")}}))?;
    assert_eq!(requests()?, warm);
    assert!(
        shown
            .get("error")
            .is_some_and(|error| error.to_string().contains("helper"))
    );
    let second = browser.send(
        "POST",
        "/api/uploads",
        "application/octet-stream",
        &fs::read(&helper)?,
    )?;
    let one = upload.body.text("/upload");
    let two = second.body.text("/upload");
    let set = |first: &str, other: &str| {
        browser.act(&json!({
            "type":"prepare-upload","data":{"upload":first, "additional_uploads":[other]}
        }))
    };
    assert!(set(&one, "missing")?.pointer("/result/plan").is_none());
    for plan in [set(&one, &two)?, set(&two, &one)?] {
        assert_eq!(
            plan.pointer("/result/plan/items/0/id"),
            Some(&json!("helper"))
        );
        assert_eq!(
            plan.pointer("/result/plan/items/1/id"),
            Some(&json!("caller"))
        );
        let discarded =
            browser.act(&json!({"type":"discard","data":{"plan":plan.text("/result/plan/id")}}))?;
        assert_eq!(discarded.get("error"), Some(&Value::Null));
    }
    assert_eq!(
        fs::read_dir(scratch.path("data/runtime/admin/uploads"))?.count(),
        0
    );
    scratch.refused(&["plugin", "install", &main], "add the file")?;
    for (first, second) in [(&main, &helper), (&helper, &main)] {
        scratch.refused(
            &["plugin", "install", first, second],
            "Add --yes to confirm.",
        )?;
    }
    assert_eq!(requests()?, warm);
    scratch.refused(
        &["plugin", "install", &main, "helper", "--source", "test"],
        "Add --yes to confirm.",
    )?;
    assert_eq!(requests()?, warm + 1);
    check_app_offer(&scratch, &browser, &key.public)?;
    assert_eq!(requests()?, warm + 1);
    check_stale_offer(&scratch, requests)?;
    assert_eq!(
        scratch
            .json(&["plugin", "list"])?
            .list("/data/plugins")
            .len(),
        0
    );
    Ok(())
}

/// The application may see trusted choices without requesting a download.
/// An incompatible release must not be proposed even from the same source.
fn check_app_offer(scratch: &Scratch, browser: &Browser, publisher: &str) -> TestResult {
    scratch.write("data/site/public/index.html", "only after approval")?;
    fs::remove_file(scratch.path("data/site/index.html"))?;
    for version in ["^0.1", "^0.2"] {
        scratch.write("data/site/app.toml", &format!(
            "format = 1\nid = \"asking\"\nname = \"Asking\"\nversion = \"1.0.0\"\n\
             [[plugins]]\nid = \"helper\"\nversion = \"{version}\"\noperations = [\"helper.bops\"]\n\
             required = true\nreason = \"Requests\"\n"
        ))?;
        let result = browser.act(&json!({"type":"preview-app"}))?;
        let offers = result.list("/result/plan/plugins/0/offers");
        if version == "^0.1" {
            let [offer] = offers.as_slice() else {
                return Err("expected a single compatible release".into());
            };
            assert_eq!(offer.text("/source"), "test");
            assert_eq!(offer.text("/publisher"), publisher);
            assert_eq!(offer.text("/version"), "0.1.0");
        } else {
            assert_eq!(offers.len(), 0);
        }
    }
    Ok(())
}

/// An accepted pair on disk and a plan held by the running manager can
/// outlive the source settings or the actual files the operator reviewed.
fn check_stale_offer(scratch: &Scratch, requests: impl Fn() -> TestResult<u64>) -> TestResult {
    use crate::support::{Operator, names};
    use rusthost::management::{PrepareRequest, Request, Response, Wanted};
    let operator = Operator::new(scratch)?;
    let request = PrepareRequest {
        wanted: vec![Wanted::Plugin {
            id: "helper".parse()?,
            version: None,
            source: Some("test".to_owned()),
        }],
        ..PrepareRequest::default()
    };
    let prepare = || operator.ask(Request::Prepare(request.clone()));
    let cache = "data/runtime/plugins";
    let source = format!("{cache}/sources.toml");
    let settings = scratch.read(&source)?;
    let before = requests()?;
    scratch.write(&source, "damaged")?;
    assert!(prepare().is_err());
    assert_eq!(requests()?, before);
    scratch.refused(&["source", "remove", "test"], "sources.toml")?;
    assert_eq!(scratch.read(&source)?, "damaged");
    scratch.write(&source, &settings)?;
    let Response::Plan(plan) = prepare()? else {
        return Err("no plan for the restored offer".into());
    };
    assert_eq!(requests()?, before + 1);
    let filename = names(&scratch.path(cache))?
        .into_iter()
        .find(|name| {
            std::path::Path::new(name)
                .extension()
                .is_some_and(|ext| ext.eq_ignore_ascii_case("json"))
        })
        .ok_or("no cached catalogue")?;
    scratch.write(&format!("{cache}/{filename}"), "damaged")?;
    assert!(operator.commit(&plan).is_err());
    assert!(prepare().is_err());
    assert_eq!(requests()?, before + 1);
    Ok(())
}

pub fn check_app_controls(scratch: &Scratch) -> TestResult {
    wait_for_admin(scratch)?;
    let browser = Browser::signed_in(scratch)?;
    assert_eq!(browser.get("/api/status")?.status, 200);
    let kept = browser.act(&json!({ "type": "kept-app-data" }))?;
    assert_eq!(kept.get("error"), Some(&Value::Null), "{kept}");
    Ok(())
}

/// A sign-in alone doesn't exercise the management path needed by the
/// application tab. Damage in one plugin must not hide healthy plugins either.
#[test]
fn damaged_plugin_records_leave_recovery_available() -> TestResult {
    let scratch = Scratch::new("")?;
    let package = scratch.build(&Package::new("healthy", "0.1.0", &["bops", "crash"]))?;
    scratch.ok(&super::install_all(&[&package]))?;
    let bad = "data/plugins/broken/install.toml";
    let marker = "unreadable-private-marker";
    scratch.write(bad, marker)?;
    let mut instance = Instance::start(&scratch)?;
    assert_eq!(instance.get("/")?, "a page");
    scratch.refused(&["plugin", "call", "healthy.crash"], "[plugin-crashed]")?;
    check_app_controls(&scratch)?;
    let list = scratch.ok(&["plugin", "list"])?;
    assert!(list.contains("healthy") && list.contains("install.toml") && !list.contains(marker));
    let replacement = scratch.build(&Package::new("broken", "0.1.0", &["bops"]))?;
    scratch.refused(&super::install_all(&[&replacement]), "install.toml")?;
    assert_eq!(scratch.read(bad)?, marker);
    scratch.ok(&["plugin", "call", "healthy.bops"])?;
    // A live entry must not authorize writes over a damaged record either.
    let current = "data/plugins/healthy/install.toml";
    let good = scratch.read(current)?;
    scratch.write(current, marker)?;
    scratch.refused(&["plugin", "disable", "healthy"], "install.toml")?;
    scratch.refused(&["plugin", "remove", "healthy", "--yes"], "install.toml")?;
    assert_eq!(scratch.read(current)?, marker);
    check_app_controls(&scratch)?;
    scratch.write(current, &good)?;
    scratch.ok(&["plugin", "call", "healthy.bops"])?;
    // Disabling loads a fresh activation, which cannot read these settings.
    // Repairing them must suffice to enable it without restarting the host.
    let settings = "data/plugins/healthy/settings.toml";
    scratch.write(settings, "invalid = [")?;
    scratch.ok(&["plugin", "disable", "healthy"])?;
    scratch.refused(&["plugin", "enable", "healthy"], "settings.toml")?;
    // Valid TOML can still leave a rejected value in a cached activation.
    scratch.write(settings, "[settings]\ngreeting = \"\"")?;
    scratch.refused(&["plugin", "enable", "healthy"], "greeting")?;
    let corrected = "[settings]\ngreeting = \"fixed\"";
    scratch.write(settings, corrected)?;
    scratch.ok(&["plugin", "enable", "healthy"])?;
    let reply = scratch.json(&["plugin", "call", "healthy.bops"])?;
    assert_eq!(reply.text("/data/result/greeting"), "fixed");
    scratch.write(settings, "invalid = [")?;
    scratch.refused(&["plugin", "restart", "healthy"], "settings.toml")?;
    scratch.write(settings, corrected)?;
    scratch.ok(&["plugin", "restart", "healthy"])?;
    let shown = scratch.json(&["plugin", "show", "healthy"])?;
    assert!(shown.text("/data/last_failure").contains("settings.toml"));
    assert!(
        shown
            .pointer("/data/plugin/last_restart")
            .is_some_and(Value::is_i64)
    );
    instance.stop()?;

    let damaged = "data/runtime/plugins/sources.toml";
    for contents in [marker, ""] {
        scratch.write(damaged, contents)?;
        let mut instance = Instance::start(&scratch)?;
        assert_eq!(instance.get("/")?, "a page");
        check_app_controls(&scratch)?;
        let error = scratch.refused(&["plugin", "list"], "sources.toml")?;
        assert!(!error.contains(marker));
        scratch.refused(&["source", "remove", "test"], "sources.toml")?;
        assert_eq!(scratch.read(damaged)?, contents);
        instance.stop()?;
    }
    Ok(())
}

/// A failed guest must not publish the migrated database or start scheduled
/// work, even when the host and its separate administration listener are up.
#[test]
#[ignore = "needs the test application, built for wasm32-wasip2"]
fn reviewed_releases_wait_for_guest_readiness() -> TestResult {
    use crate::support::{catalogue_host, copy_folder, test_app};
    use rusthost_package::container::sums::sha256;
    use std::path::Path;

    let host = catalogue_host()?;
    let scratch = Scratch::new("")?.trusting(&host);
    fs::remove_file(scratch.path("data/site/index.html"))?;
    copy_folder(
        Path::new("tests/fixtures/test_app/app"),
        Path::new(&scratch.path("source")),
    )?;
    fs::create_dir_all(scratch.path("source/handlers"))?;
    fs::copy(test_app("probe")?, scratch.path("source/handlers/app.wasm"))?;
    let manifest = scratch.read("source/app.toml")?;
    let source = host.url();
    let build = |version: &str, selector: &str| -> TestResult<String> {
        let mut text = manifest.replace("0.1.0", version);
        if selector == "blocked" {
            text = text
                .replace("schema = 1", "schema = 2")
                .replace("1 min", "50 ms");
            scratch.write("source/migrations/0002_reset.sql", "DELETE FROM marks;")?;
        }
        scratch.write(
            "source/app.toml",
            &format!("update_source = {source:?}\nreadiness = {selector:?}\n{text}"),
        )?;
        let built = scratch.json(&["package", "build", "source", "--out", "packages"])?;
        Ok(scratch.path(&built.text("/file")))
    };
    let first = build("0.1.0", "ok")?;
    let next = build("0.2.0", "ok")?;
    let broken = build("0.3.0", "blocked")?;
    let instance = Instance::start(&scratch)?;
    wait_for_admin(&scratch)?;
    let browser = Browser::signed_in(&scratch)?;
    scratch.ok(&["app", "install", &first, "--yes"])?;
    assert_eq!(instance.get("/probe/mark?text=keep")?, "done");
    for (version, path) in [("0.2.0", next), ("0.3.0", broken)] {
        let bytes = fs::read(path)?;
        let hash = sha256(&bytes);
        let release = json!({
            "version": version, "url": source.replace("catalogue.json", "releases/probe.rha"),
            "engine": env!("CARGO_PKG_VERSION"), "api": "^1.0", "size": bytes.len(),
            "sha256": hash, "notes": "Read this first"
        });
        let incompatible = json!({
            "version": "9.0.0", "url": source.replace("catalogue.json", "next.rha"),
            "engine": env!("CARGO_PKG_VERSION"), "api": "^9.0", "size": bytes.len(), "sha256": hash
        });
        let catalogue = json!({"id":"probe","releases":[incompatible,release]});
        host.server()
            .write("data/site/catalogue.json", &catalogue.to_string())?;
        let checked = browser.act(&json!({"type":"check-app-updates"}))?;
        assert_eq!(
            checked.text("/result/app/release/version"),
            version,
            "{checked}"
        );
        assert_eq!(checked.text("/result/app/release/notes"), "Read this first");
        let download = json!({"type":"download-app-update","data":{"sha256":hash}});
        if version == "0.2.0" {
            host.server()
                .write("data/site/releases/probe.rha", "wrong bytes")?;
            let refused = browser.act(&download)?;
            assert_eq!(refused.text("/error/code"), "not-trusted", "{refused}");
        }
        fs::write(host.server().path("data/site/releases/probe.rha"), bytes)?;
        let prepared = browser.act(&download)?;
        assert_eq!(prepared.text("/result/plan/version"), version, "{prepared}");
        assert_eq!(instance.get("/probe/count?text=keep")?, "1");
        let approve = json!({
            "type": "approve-app",
            "data": { "plan": prepared.text("/result/plan/plan"), "without": [] }
        });
        if version == "0.2.0" {
            let done = browser.act(&approve)?;
            assert!(done.text("/error/message").is_empty(), "{done}");
        } else {
            check_rollback(&scratch, &browser, &instance, &approve)?;
        }
        assert_eq!(
            scratch.json(&["app", "status"])?.text("/data/app/version"),
            "0.2.0"
        );
        assert_eq!(instance.get("/probe/count?text=keep")?, "1");
    }
    Ok(())
}

fn check_rollback(
    scratch: &Scratch,
    browser: &Browser,
    instance: &Instance,
    approve: &Value,
) -> TestResult {
    let mut operation = browser.post("/api/actions", approve)?.body;
    let path = format!("/api/operations/{}", operation.text("/id"));
    while operation.text("/is_finished") == "false"
        && !operation.text("/phase").contains("startup health")
    {
        operation = browser.get(&path)?.body;
    }
    assert_eq!(operation.text("/is_finished"), "false", "{operation}");
    assert_eq!(browser.get("/api/status")?.status, 200);
    assert!(
        instance
            .get("/probe/ok")
            .is_err_and(|e| e.to_string().contains("503"))
    );
    std::thread::sleep(Duration::from_millis(200));
    let db = rusqlite::Connection::open(scratch.path("data/app-data/probe/database.sqlite"))?;
    for table in ["marks", "_rusthost_jobs"] {
        let count: i64 = db.query_row(&format!("SELECT count(*) FROM {table}"), (), |row| {
            row.get(0)
        })?;
        assert_eq!(count, 0, "{table}");
    }
    drop(db);
    while operation.text("/is_finished") == "false" {
        std::thread::sleep(Duration::from_millis(100));
        operation = browser.get(&path)?.body;
    }
    let failure = operation.text("/error/message");
    assert!(
        failure.contains("readiness failed")
            && (failure.contains("handler_time") || failure.contains("request_timeout"))
            && failure.contains("previous version is running again"),
        "{operation}"
    );
    assert!(
        browser
            .get("/api/status")?
            .body
            .text("/update_history/0")
            .contains("Rolling back")
    );

    Ok(())
}

/// A failed replacement must leave the checked service and its original
/// private state usable. Other clients can still work during the handshake.
#[test]
fn live_service_update_and_restart_keep_admin_available() -> TestResult {
    let scratch = Scratch::new("")?;
    let id = "trace-watch";
    let package =
        |version, ops: &[&str]| scratch.build(&Package::new(id, version, ops).persistent());
    let first = package("0.1.0", &["watch", "bops"])?;
    let second = package("0.2.0", &["watch", "bops"])?;
    let broken = package("0.3.0", &["watch", "bops", "nonsense"])?;
    let other = scratch.build(&Package::new("other", "1.0.0", &["bops"]))?;
    let instance = Instance::start(&scratch)?;
    wait_for_admin(&scratch)?;
    let browser = Browser::signed_in(&scratch)?;
    scratch.ok(&super::install_all(&[&first, &other]))?;
    let starts = "data/plugins/trace-watch/state/starts";
    let hold = scratch.write("data/plugins/trace-watch/state/hold-start", "")?;
    let updating = scratch.spawn(&super::install_over(&second))?;
    scratch.wait_for(&["plugin", "show", id], |_| {
        scratch
            .read(starts)
            .is_ok_and(|text| text.ends_with("0.2.0\n"))
    })?;
    assert_eq!(browser.get("/api/status")?.status, 200);
    // Recovery writes to an unrelated plugin must complete before we let
    // the replacement finish. A competing write to the same one must fail.
    scratch.refused(&["plugin", "restart", id], "change in progress")?;
    scratch.ok(&["plugin", "disable", "other"])?;
    let restored = browser.act(&json!({"type":"enable","data":"other"}))?;
    assert!(restored.text("/error/message").is_empty(), "{restored}");
    scratch.ok(&["plugin", "call", "other.bops"])?;
    assert_eq!(instance.get("/")?, "a page");
    fs::remove_file(hold)?;
    let finished = updating.wait_with_output()?;
    assert!(
        finished.status.success(),
        "{}",
        super::support::printed(&finished)
    );
    let restarted = browser.act(&json!({"type":"restart","data":id}))?;
    assert!(restarted.text("/error/message").is_empty(), "{restarted}");
    assert_eq!(scratch.read(starts)?, "0.1.0\n0.2.0\n0.2.0\n");
    let sent = browser.send(
        "POST",
        "/api/uploads",
        "application/octet-stream",
        &fs::read(broken)?,
    )?;
    let plan = browser
        .act(&json!({"type":"prepare-upload","data":{"upload":sent.body.text("/upload")}}))?;
    let refused = browser.act(&json!({
        "type": "commit",
        "data": {
            "plan": plan.text("/result/plan/id"), "enable": true,
            "accept": ["unverified", "reuse-data"]
        }
    }))?;
    assert!(
        refused
            .text("/result/0/error/message")
            .contains("Recovered trace-watch 0.2.0"),
        "{refused}"
    );
    assert_eq!(scratch.read(starts)?, "0.1.0\n0.2.0\n0.2.0\n0.2.0\n");
    assert_eq!(
        scratch
            .json(&["plugin", "call", "trace-watch.bops"])?
            .text("/data/result/version"),
        "0.2.0"
    );
    assert!(
        browser
            .get("/api/status")?
            .body
            .text("/update_history/0")
            .contains("Recovered")
    );
    Ok(())
}
