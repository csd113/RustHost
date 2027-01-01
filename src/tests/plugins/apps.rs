//! Applications end to end, with real WebAssembly components. They need the
//! `wasm32-wasip2` target, which the ordinary toolchain does not have, so they
//! run only on request. `CONTRIBUTING.md` has the commands.

mod approval;
mod lifecycle;
mod media;
mod postboard;
#[cfg(unix)]
mod recovery;

use std::{
    fs,
    io::{Read as _, Write as _},
    net::TcpStream,
    path::Path,
    time::{Duration, Instant},
};

use super::{
    install_all,
    support::{
        Instance, PATIENCE, Package, RETRY, Scratch, TestResult, copy_folder, names, test_app,
    },
};

/// Far below any limit of a call, so an answer in this time waited for none.
const PROMPT: Duration = Duration::from_secs(2);

struct Answer {
    status: u16,
    head: String,
    body: String,
}

impl Answer {
    fn header(&self, name: &str) -> &str {
        self.head
            .lines()
            .filter_map(|line| line.split_once(": "))
            .find(|(found, _)| found.eq_ignore_ascii_case(name))
            .map_or("", |(_, value)| value)
    }
}

/// A browser, as far as these tests need one.
#[derive(Clone)]
struct Visitor {
    port: u16,
    cookie: String,
}

impl Visitor {
    const fn new(scratch: &Scratch) -> Self {
        Self {
            port: scratch.port(),
            cookie: String::new(),
        }
    }

    fn open(&self, method: &str, path: &str, headers: &str, body: &str) -> TestResult<TcpStream> {
        let mut stream = TcpStream::connect(("127.0.0.1", self.port))?;
        stream.set_read_timeout(Some(PATIENCE))?;
        write!(
            stream,
            "{method} {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\nCookie: {}\r\n\
             Content-Length: {}\r\n{headers}\r\n{body}",
            self.cookie,
            body.len()
        )?;
        Ok(stream)
    }

    fn send(&mut self, method: &str, path: &str, headers: &str, body: &str) -> TestResult<Answer> {
        let mut bytes = Vec::new();
        self.open(method, path, headers, body)?
            .read_to_end(&mut bytes)?;
        let text = String::from_utf8_lossy(&bytes).into_owned();
        let (head, body) = text.split_once("\r\n\r\n").ok_or("no answer")?;
        let status = head.split(' ').nth(1).ok_or("no status")?.parse()?;
        let answer = Answer {
            status,
            head: head.to_owned(),
            body: body.to_owned(),
        };
        if let Some((cookie, _)) = answer.header("set-cookie").split_once(';') {
            cookie.clone_into(&mut self.cookie);
        }
        Ok(answer)
    }

    fn get(&mut self, path: &str) -> TestResult<Answer> {
        self.send("GET", path, "", "")
    }

    /// Submit a form like a page of the site itself does.
    fn post(&mut self, path: &str, form: &str) -> TestResult<Answer> {
        let headers = "Content-Type: application/x-www-form-urlencoded\r\n\
                       Sec-Fetch-Site: same-origin\r\n";
        self.send("POST", path, headers, form)
    }

    fn upload(&mut self, path: &str, text: &str, file: &str) -> TestResult<Answer> {
        let body = multipart(text, file);
        self.send("POST", path, MULTIPART, &body)
    }
}

const MULTIPART: &str =
    "Content-Type: multipart/form-data; boundary=XyZ\r\nSec-Fetch-Site: same-origin\r\n";

fn multipart(text: &str, file: &str) -> String {
    format!(
        "--XyZ\r\nContent-Disposition: form-data; name=\"text\"\r\n\r\n{text}\r\n--XyZ\r\n\
         Content-Disposition: form-data; name=\"file\"; filename=\"../a.txt\"\r\n\
         Content-Type: text/plain\r\n\r\n{file}\r\n--XyZ--\r\n"
    )
}

/// Repeat until `check` gives a value.
fn wait<T>(what: &str, mut check: impl FnMut() -> TestResult<Option<T>>) -> TestResult<T> {
    let start = Instant::now();
    loop {
        if let Some(found) = check()? {
            return Ok(found);
        }
        if start.elapsed() > PATIENCE {
            return Err(format!("{what} did not happen").into());
        }
        std::thread::sleep(RETRY);
    }
}

fn wait_for_page(visitor: &mut Visitor, path: &str, expected: &str) -> TestResult<String> {
    let mut last = String::new();
    let result = wait(expected, || {
        let answer = visitor.get(path)?;
        last = format!("{}\n{}", answer.head, answer.body);
        Ok(answer.body.contains(expected).then_some(answer.body))
    });
    result.map_err(|error| format!("{path}: {error}: {last}").into())
}

/// Install the application `name` in the site folder.
fn with_app(name: &str, folder: &str, settings: &str) -> TestResult<Scratch> {
    let scratch = Scratch::new(settings)?;
    fs::remove_dir_all(scratch.path("data/site"))?;
    copy_folder(Path::new(folder), Path::new(&scratch.path("data/site")))?;
    fs::create_dir_all(scratch.path("data/site/handlers"))?;
    fs::copy(test_app(name)?, scratch.path("data/site/handlers/app.wasm"))?;
    Ok(scratch)
}

fn with_notes() -> TestResult<Scratch> {
    with_app("notes", "tests/fixtures/notes/app", "")
}

fn with_probe() -> TestResult<Scratch> {
    with_app("probe", "tests/fixtures/test_app/app", "")
}

fn install_thing(scratch: &Scratch) -> TestResult {
    let package = Package::new(
        "thing",
        "0.1.0",
        &["bops", "copy", "break", "crash", "stall"],
    );
    let package = scratch.build(&package)?;
    scratch.ok(&install_all(&[&package])).map(drop)
}

fn approve(scratch: &Scratch) -> TestResult {
    scratch.ok(&["app", "approve", "--yes"]).map(drop)
}

/// The files of the application that are stored, finished or not.
fn stored(scratch: &Scratch, id: &str) -> TestResult<usize> {
    let mut count = 0_usize;
    for name in ["files", "tmp"] {
        let mut folders = vec![scratch.path(&format!("data/app-data/{id}/{name}"))];
        while let Some(folder) = folders.pop() {
            for name in names(&folder)? {
                let path = format!("{folder}/{name}");
                if Path::new(&path).is_dir() {
                    folders.push(path);
                } else {
                    count = count.saturating_add(1);
                }
            }
        }
    }
    Ok(count)
}

fn retire_while_copying(scratch: &Scratch) -> TestResult {
    // While this copy runs, enough shorter jobs finish to pass the host's
    // retention window. Its follow-up must still receive the result.
    let db = || rusqlite::Connection::open(scratch.path("data/app-data/notes/database.sqlite"));
    db()?.execute(
        "WITH RECURSIVE jobs(n) AS (VALUES(1) UNION ALL SELECT n+1 FROM jobs WHERE n<1001) \
         INSERT INTO _rusthost_jobs (id,name,is_task,scheduled,args,inputs,state,outputs,created,finished) \
         SELECT 'quick-'||n,'count-notes',1,0,'{}','[]','succeeded','[]',unixepoch(),unixepoch() FROM jobs",
        [],
    )?;
    wait("the completion task to finish and release the job", || {
        let pending: i64 = db()?.query_row(
            "SELECT count(*) FROM _rusthost_jobs WHERE name = 'thing.copy' OR finished IS NULL",
            [],
            |row| row.get(0),
        )?;
        Ok((pending == 0).then_some(()))
    })
}

/// Detects an account that reads or changes what belongs to another, and data
/// that a restart loses. The example application is used as its users do.
#[test]
#[ignore = "needs the example application, built for wasm32-wasip2"]
fn accounts_keep_their_notes_files_and_jobs_apart() -> TestResult {
    let scratch = with_notes()?;
    let mut instance = Instance::start(&scratch)?;
    let fixture = scratch.build_manifest(
        "tests/fixtures/thing/plugin.toml",
        &crate::support::target(),
    )?;
    scratch.ok(&install_all(&[&fixture]))?;
    approve(&scratch)?;

    let (mut ann, mut ben) = (Visitor::new(&scratch), Visitor::new(&scratch));
    assert_eq!(ann.get("/notes")?.header("location"), "/", "not signed in");
    assert_eq!(ann.get("/greeting")?.header("location"), "/");
    let made = ann.post("/account", "name=ann&password=correct+horse")?;
    assert_eq!((made.status, made.header("location")), (303, "/notes"));
    let cookie = made.header("set-cookie").to_owned();
    assert!(cookie.contains("HttpOnly") && cookie.contains("SameSite=Lax"));
    assert!(!cookie.contains("Secure"), "this is not HTTPS: {cookie}");
    ben.post("/account", "name=ben&password=battery+staple")?;
    assert_eq!(
        Visitor::new(&scratch)
            .post("/session", "name=ann&password=battery+staple")?
            .status,
        401
    );

    let made = ann.upload("/notes", "ann's <b>secret</b>", "small text")?;
    assert_eq!(made.header("location"), "/notes/1");
    assert!(ann.get("/notes/1")?.body.contains("&lt;b&gt;secret"));
    let file = ann.get("/notes/1/file")?;
    assert_eq!(file.body, "small text");
    assert_eq!(file.header("cache-control"), "private, no-store");
    let part = ann.send("GET", "/notes/1/file", "Range: bytes=6-9\r\n", "")?;
    assert_eq!((part.status, part.body.as_str()), (206, "text"));
    assert_eq!(ann.post("/notes/1/copy", "")?.status, 303);
    wait_for_page(&mut ann, "/notes/1/copy", "%")?;

    for path in ["/notes/1", "/notes/1/file", "/notes/1/copy"] {
        assert_eq!(ben.get(path)?.status, 404, "{path}");
    }
    for path in [
        "/notes/1",
        "/notes/1/delete",
        "/notes/1/copy",
        "/notes/1/copy/cancel",
    ] {
        assert_eq!(
            ben.post(path, "text=changed&attempt=1")?.status,
            404,
            "{path}"
        );
    }
    assert!(!ben.get("/notes")?.body.contains("secret"));

    assert_eq!(ann.post("/notes/1/copy/cancel", "attempt=1")?.status, 303);
    wait_for_page(&mut ann, "/notes/1/copy", "Cancelled")?;
    assert_eq!(ann.get("/notes/1/file")?.body, "small text");
    assert_eq!(ann.get("/notes/1/results/1")?.status, 404);
    assert_eq!(ann.post("/notes/1/copy/retry", "attempt=1")?.status, 303);
    assert_eq!(ann.post("/notes/1/copy/cancel", "attempt=1")?.status, 409);
    retire_while_copying(&scratch)?;
    let finished = ann.get("/notes/1/copy")?.body;
    assert!(finished.contains("Succeeded"), "the result was lost");
    assert_eq!(ann.get("/notes/1/file")?.body, "small text");
    assert_eq!(ann.get("/notes/1/results/2")?.body, "SMALL TEXT");
    assert_eq!(ben.get("/notes/1/results/2")?.status, 404);
    assert_eq!(ben.post("/notes/1/copy/retry", "attempt=2")?.status, 404);
    assert!(ann.get("/greeting")?.body.contains("\"bops\":3"));

    instance.stop()?;
    let _instance = Instance::start(&scratch)?;
    let history = wait_for_page(&mut ann, "/notes/1", "secret")?;
    assert!(history.contains("Cancelled") && history.contains("Succeeded"));
    assert_eq!(ann.get("/notes/1/file")?.body, "small text");
    assert_eq!(ann.get("/notes/1/results/2")?.body, "SMALL TEXT");
    assert!(
        ann.get("/notes/1/copy?attempt=1")?
            .body
            .contains("Cancelled")
    );
    assert_eq!(ann.post("/notes/1/delete", "")?.status, 303);
    assert_eq!(ann.get("/notes/1/results/2")?.status, 404);
    assert_eq!(stored(&scratch, "notes")?, 0);
    ann.post("/session/end", "")?;
    let mut old = Visitor {
        cookie: cookie.split(';').next().unwrap_or_default().to_owned(),
        ..ann
    };
    assert_eq!(old.get("/notes")?.header("location"), "/");

    // Without the plugin, everything else goes on.
    scratch.ok(&["plugin", "disable", "thing", "--yes"])?;
    assert_eq!(ben.get("/greeting")?.status, 503);
    assert_eq!(ben.get("/notes")?.status, 200);

    // An unreadable account ID in a restored session must lead back to
    // sign-in. Checking only for a session there caused a redirect loop.
    rusqlite::Connection::open(scratch.path("data/app-data/notes/database.sqlite"))?
        .execute("UPDATE _rusthost_sessions SET subject = 'invalid'", [])?;
    assert_eq!(ben.get("/notes")?.header("location"), "/");
    assert_eq!(ben.get("/")?.status, 200);
    Ok(())
}

/// Operator calls between plugins do not cover the application's own
/// grant or the effect of an indirect dependency on its public listener.
#[test]
#[ignore = "needs the test application, built for wasm32-wasip2"]
fn an_application_uses_and_can_recover_its_indirect_dependency() -> TestResult {
    let scratch = with_probe()?;
    let path = "data/site/app.toml";
    let manifest = scratch.read(path)?;
    let (head, _) = manifest.split_once("[[plugins]]").ok_or("missing plugin")?;
    let manifest = format!(
        "{head}[[plugins]]\nid = \"thing\"\nversion = \"^0.1\"\noperations = [\"thing.relay\"]\n\
         required = false\nreason = \"Relay a request\"\n"
    );
    scratch.write(path, &manifest)?;
    let relay = Package::new("thing", "0.1.0", &["relay"]).needs("leaf", &["bops"]);
    let leaf = scratch.build(&Package::new("leaf", "0.1.0", &["bops"]))?;
    let update = scratch.build(&Package::new("leaf", "0.1.1", &["bops"]))?;
    scratch.ok(&install_all(&[&scratch.build(&relay)?, &leaf]))?;
    let _instance = Instance::start(&scratch)?;
    let mut visitor = Visitor::new(&scratch);
    let call = "/probe/call?text=thing.relay";
    for required in [false, true] {
        if required {
            scratch.write(
                path,
                &manifest.replace("required = false", "required = true"),
            )?;
        }
        approve(&scratch)?;
        assert!(visitor.get(call)?.body.contains("\"bops\":2"));
        let review = scratch.refused(
            &["plugin", "install", &update],
            "Application probe via thing",
        )?;
        let impact = if required {
            "may return 503"
        } else {
            "may temporarily lose a feature"
        };
        assert!(
            review.contains(impact) && review.contains("Used by thing"),
            "{review}"
        );
        let impact = scratch.refused(
            &["plugin", "disable", "leaf"],
            "Application probe via thing",
        )?;
        let effect = if required {
            "will not work"
        } else {
            "loses a feature"
        };
        assert!(
            impact.contains(&format!("Application probe via thing: {effect}"))
                && impact.contains("thing.relay")
                && impact.contains("leaf.bops"),
            "{impact}"
        );
        for disable_caller in [false, true] {
            scratch.ok(&["plugin", "disable", "leaf", "--yes"])?;
            if disable_caller {
                // A disabled caller still needs a link to its provider.
                scratch.ok(&["plugin", "disable", "thing", "--yes"])?;
                scratch.refused(&["plugin", "enable", "thing"], "leaf")?;
            } else {
                assert_eq!(
                    visitor.get("/probe/ok")?.status,
                    if required { 503 } else { 200 }
                );
                assert_ne!(visitor.get(call)?.status, 200);
            }
            let status = scratch.json(&["app", "status"])?;
            assert!(
                status.pointer("/data/app/plugin_checks/leaf").is_some(),
                "{status}"
            );
            // An enabled caller must recover when only its provider returns.
            scratch.ok(&["plugin", "enable", "leaf"])?;
            if disable_caller {
                scratch.ok(&["plugin", "enable", "thing"])?;
            }
            if required && !disable_caller {
                // A failed on-demand launch closes the app. Once the transient
                // fault clears it must reopen without another operator action.
                let state = scratch.path("data/plugins/leaf/state");
                let offline = scratch.path("leaf-offline");
                fs::rename(&state, &offline)?;
                assert_ne!(visitor.get(call)?.status, 200);
                assert_eq!(visitor.get("/probe/ok")?.status, 503);
                fs::rename(offline, state)?;
                wait_for_page(&mut visitor, "/probe/ok", "done")?;
            }
            wait_for_page(&mut visitor, call, "\"bops\":2")?;
        }
    }
    check_repaired_caller(&scratch, &update)?;
    wait_for_page(&mut visitor, call, "\"bops\":2")?;
    Ok(())
}

// A failed activation still has required calls. A repair also changes
// the live impact of a compatible update without changing either record.
fn check_repaired_caller(scratch: &Scratch, compatible: &str) -> TestResult {
    use crate::support::Operator;
    use rusthost::management::{PrepareRequest, Request, Response, Wanted};

    let settings = "data/plugins/thing/settings.toml";
    let saved = scratch.read(settings)?;
    scratch.write(settings, "invalid = [")?;
    scratch.refused(&["plugin", "restart", "thing"], "settings.toml")?;
    let incompatible = scratch.build(&Package::new("leaf", "0.1.2", &["stall"]))?;
    scratch.refused(&["plugin", "install", &incompatible], "leaf.bops")?;
    scratch.refused(
        &["plugin", "disable", "leaf"],
        "Application probe via thing",
    )?;
    let readme = "data/plugins/thing/package/README.md";
    let original = scratch.read(readme)?;
    scratch.write(readme, "damaged")?;
    scratch.refused(&["plugin", "restart", "thing"], "README.md")?;
    scratch.refused(
        &["plugin", "disable", "leaf"],
        "Application probe via thing",
    )?;
    scratch.write(readme, &original)?;
    scratch.refused(&["plugin", "restart", "thing"], "settings.toml")?;
    let operator = Operator::new(scratch)?;
    let Response::Plan(plan) = operator.ask(Request::Prepare(PrepareRequest {
        wanted: vec![Wanted::File(compatible.into())],
        ..PrepareRequest::default()
    }))?
    else {
        return Err("missing provider update plan".into());
    };
    scratch.write(settings, &saved)?;
    scratch.ok(&["plugin", "restart", "thing"])?;
    let error = operator
        .commit(&plan)
        .err()
        .ok_or("accepted a stale provider update")?;
    assert!(
        error.to_string().contains("changed during review"),
        "{error}"
    );
    Ok(())
}

/// Detects a request that another site can forge in the name of a visitor, and
/// cookies of `RustHost` that reach the application or are set by it.
#[test]
#[ignore = "needs the test application, built for wasm32-wasip2"]
fn sessions_cannot_be_forged_or_read() -> TestResult {
    let scratch = with_probe()?;
    let _instance = Instance::start(&scratch)?;
    approve(&scratch)?;
    let mut visitor = Visitor::new(&scratch);
    visitor.get("/probe/sign-in?text=ann")?;
    assert_eq!(visitor.get("/probe/subject")?.body, "ann");
    let token = visitor.get("/probe/token")?.body;

    let form = "Content-Type: application/x-www-form-urlencoded\r\n";
    let foreign = format!("{form}Origin: https://evil.example\r\n");
    let own = format!("{form}Origin: http://localhost\r\n");
    let with_header = format!("X-CSRF-Token: {token}\r\n");
    let field = format!("_token={token}");
    let multipart = multipart("x", "y").replace(
        "name=\"text\"\r\n\r\nx",
        &format!("name=\"_token\"\r\n\r\n{token}"),
    );
    for (headers, body, status) in [
        (form, "", 403),
        (form, "_token=wrong", 403),
        (&foreign, "", 403),
        (form, field.as_str(), 200),
        (&own, "", 200),
        (&with_header, "", 200),
        (
            "Content-Type: multipart/form-data; boundary=XyZ\r\n",
            &multipart,
            200,
        ),
    ] {
        let answer = visitor.send("POST", "/probe/ok", headers, body)?;
        assert_eq!(answer.status, status, "{headers}{body}");
    }
    assert_eq!(visitor.send("POST", "/open", &foreign, "")?.status, 200);

    // The host pre-read the token. Only the guest's fields remain and
    // the form is still available exactly once.
    let field = format!("{field}&title=hello");
    let cached = visitor.send("POST", "/probe/form-first", form, &field)?;
    assert_eq!(cached.body, "1 conflict invalid-arguments");

    let mut with_more = visitor.clone();
    with_more.cookie.push_str("; theme=dark; rusthost_admin=x");
    let seen = with_more
        .send(
            "GET",
            "/probe/headers",
            "X-Forwarded-For: 203.0.113.9\r\nX-Real-IP: 203.0.113.9\r\nX-Own: yes\r\n",
            "",
        )?
        .body;
    assert!(seen.contains("cookie: theme=dark\n") && seen.contains("x-own: yes"));
    assert!(!seen.contains("rusthost") && !seen.contains("203.0.113.9"));

    for path in ["/probe/cookie", "/probe/nameless"] {
        let stolen = Visitor::new(&scratch).get(path)?;
        assert_eq!((stolen.status, stolen.header("set-cookie")), (500, ""));
    }
    let mut old = visitor.clone();
    visitor.get("/probe/sign-out")?;
    assert_eq!(old.get("/probe/subject")?.body, "");
    Ok(())
}

/// Detects a guest that takes the server down with it, keeps its place after
/// its end, or leaves half of its work behind.
#[test]
#[ignore = "needs the test application, built for wasm32-wasip2"]
fn a_failing_call_harms_nothing_else() -> TestResult {
    let scratch = with_probe()?;
    let instance = Instance::start(&scratch)?;
    install_thing(&scratch)?;
    approve(&scratch)?;
    scratch.ok(&[
        "app",
        "settings",
        "--set",
        "limits.handler_time=1 s",
        "--set",
        "limits.request_timeout=3 s",
        "--set",
        "limits.max_concurrent_requests=2",
    ])?;
    let mut visitor = Visitor::new(&scratch);
    assert_eq!(visitor.get("/probe/mark?text=before")?.status, 200);

    let slow = "/probe/sql?text=WITH+RECURSIVE+n(i)+AS+(SELECT+1+UNION+ALL+SELECT+i%2B1+FROM+n)\
                +SELECT+count(*)+FROM+n";
    for (path, status) in [
        ("/probe/loop", 503),
        ("/probe/trap", 500),
        ("/probe/memory", 500),
        ("/probe/half", 500),
        ("/probe/error", 500),
        ("/probe/large", 500),
        (slow, 503),
        // Waits in the host and holds the only writer.
        ("/probe/wait", 503),
    ] {
        // Two at once take both places.
        let start = Instant::now();
        let mut other = visitor.clone();
        let other = std::thread::spawn(move || other.get(path).map(|answer| answer.status).ok());
        assert_eq!(visitor.get(path)?.status, status, "{path}");
        let other = other.join().map_err(|_panic| "the thread failed")?;
        assert_eq!(other, Some(status), "{path}");
        assert!(start.elapsed() < Duration::from_secs(12), "{path}");
        assert_eq!(visitor.get("/probe/ok")?.status, 200, "after {path}");
        assert_eq!(
            visitor.get("/probe/mark?text=after")?.status,
            200,
            "after {path}"
        );
    }
    assert_eq!(visitor.get("/probe/count?text=half")?.body, "0");
    assert_eq!(visitor.get("/probe/count?text=wait")?.body, "0");
    assert_eq!(visitor.get("/probe/count?text=before")?.body, "1");

    // Both places are taken. Everything that is not the application goes on.
    let taken = [
        visitor.open("GET", "/probe/loop", "", "")?,
        visitor.open("GET", "/probe/nap", "", "")?,
    ];
    std::thread::sleep(RETRY);
    let start = Instant::now();
    instance.get("/health")?;
    instance.get("/ready")?;
    assert!(instance.get("/")?.contains("probe"));
    assert!(start.elapsed() < PROMPT);
    scratch.ok(&["app", "status"])?;
    assert!(start.elapsed() < PROMPT);
    drop(taken);
    Ok(())
}

/// Detects a visitor who leaves, or a stop, while the guest waits in the host:
/// the place and the writer have to be free again long before the limit.
#[test]
#[ignore = "needs the test application, built for wasm32-wasip2"]
fn leaving_ends_the_work_in_the_host() -> TestResult {
    let scratch = with_probe()?;
    let _instance = Instance::start(&scratch)?;
    install_thing(&scratch)?;
    // So that a call that goes on in the plugin blocks the next one.
    let limit = "limits.max_concurrent_requests=1";
    scratch.ok(&["plugin", "settings", "thing", "--set", limit])?;
    approve(&scratch)?;
    scratch.ok(&[
        "app",
        "settings",
        "--set",
        "limits.max_concurrent_requests=1",
    ])?;
    let mut visitor = Visitor::new(&scratch);
    for path in ["/probe/wait", "/probe/nap", "/probe/loop"] {
        let start = Instant::now();
        let waiting = visitor.open("GET", path, "", "")?;
        std::thread::sleep(Duration::from_millis(300));
        // The control: the place is really taken.
        assert_eq!(visitor.get("/probe/ok")?.status, 503, "{path}");
        drop(waiting);
        wait("a free place", || {
            Ok((visitor.get("/probe/mark?text=next")?.status == 200).then_some(()))
        })?;
        wait("a free plugin", || {
            Ok((visitor.get("/probe/call?text=thing.bops")?.status == 200).then_some(()))
        })?;
        assert!(start.elapsed() < Duration::from_secs(8), "{path}");
    }
    // Stopping the application does not wait for it either.
    let waiting = visitor.open("GET", "/probe/wait", "", "")?;
    std::thread::sleep(Duration::from_millis(300));
    let start = Instant::now();
    scratch.ok(&["app", "cancel", "--yes", "--publish-files"])?;
    assert!(start.elapsed() < Duration::from_secs(8));
    drop(waiting);
    Ok(())
}

/// Detects uploads that stay on the disk although nobody kept them.
#[test]
#[ignore = "needs the test application, built for wasm32-wasip2"]
fn only_kept_uploads_stay() -> TestResult {
    let scratch = with_probe()?;
    let _instance = Instance::start(&scratch)?;
    approve(&scratch)?;
    let mut visitor = Visitor::new(&scratch);
    let read = visitor.post("/probe/read-first", "a=b")?;
    assert_eq!(read.body, "[] [97] invalid-arguments");
    let parsed = visitor.post("/probe/form-first", "a=b")?;
    assert_eq!(parsed.body, "1 conflict invalid-arguments");
    // After deletion neither keep path can rely on the original upload.
    let deleted = visitor.upload("/probe/form-delete", "a", "content")?;
    assert_eq!(deleted.body, "conflict not-found not-found");
    assert_eq!(stored(&scratch, "probe")?, 0);
    for (path, status) in [
        ("/probe/form", 200),
        ("/probe/form-trap", 500),
        ("/probe/form-dropped", 200),
        ("/probe/form-held", 500),
    ] {
        assert_eq!(visitor.upload(path, "a", "content")?.status, status);
        assert_eq!(stored(&scratch, "probe")?, 0, "{path}");
    }
    // The visitor leaves in the middle of a file.
    let body = multipart("a", &"x".repeat(100_000));
    let half = body.get(..60_000).ok_or("too short")?;
    let mut stream = TcpStream::connect(("127.0.0.1", scratch.port()))?;
    write!(
        stream,
        "POST /probe/form HTTP/1.1\r\nHost: localhost\r\nContent-Length: {}\r\n{MULTIPART}\r\n{half}",
        body.len()
    )?;
    wait("an unfinished upload", || {
        Ok((stored(&scratch, "probe")? == 1).then_some(()))
    })?;
    drop(stream);
    wait("the cleanup", || {
        Ok((stored(&scratch, "probe")? == 0).then_some(()))
    })?;
    let large = "x".repeat(9_000_000);
    assert_eq!(visitor.upload("/probe/form", "a", &large)?.status, 413);
    assert_eq!(stored(&scratch, "probe")?, 0);

    let kept = visitor.upload("/probe/form-kept", "a", "content")?.body;
    assert_eq!(stored(&scratch, "probe")?, 1);
    let file = visitor.get(&format!("/probe/file?id={kept}"))?;
    assert_eq!(file.body, "content");
    for id in ["../../owner.toml", "..%2Fdatabase.sqlite", "nothing"] {
        assert_eq!(visitor.get(&format!("/probe/file?id={id}"))?.status, 500);
    }
    Ok(())
}

/// Detects a way out of the private database.
#[test]
#[ignore = "needs the test application, built for wasm32-wasip2"]
fn statements_stay_inside_the_database() -> TestResult {
    let scratch = with_probe()?;
    let _instance = Instance::start(&scratch)?;
    approve(&scratch)?;
    let mut visitor = Visitor::new(&scratch);
    let mut run = |kind: &str, sql: &str| -> TestResult<Answer> {
        visitor.get(&format!("/probe/{kind}?text={}", sql.replace(' ', "+")))
    };
    assert_eq!(run("sql", "SELECT * FROM marks")?.body, "0 rows");
    for sql in [
        "SELECT * FROM _rusthost_sessions",
        "SELECT * FROM _RustHost_migrations",
        "SELECT load_extension('x')",
        "PRAGMA journal_mode = DELETE",
        "INSERT INTO marks VALUES ('x')",
    ] {
        assert_eq!(run("sql", sql)?.status, 500, "{sql}");
    }
    for sql in [
        "ATTACH 'other.sqlite' AS other",
        "VACUUM INTO 'other.sqlite'",
        "CREATE TABLE _rusthost_x (a)",
        "DELETE FROM _rusthost_sessions",
        "ALTER TABLE marks RENAME TO _rusthost_marks",
        "PRAGMA writable_schema = 1",
        "COMMIT",
        "CREATE TRIGGER t AFTER INSERT ON _rusthost_sessions BEGIN SELECT 1; END",
        // Core would write to these instead of its own, or change them with them.
        "CREATE TEMP TABLE t (a)",
        "CREATE TEMP TRIGGER t AFTER INSERT ON marks BEGIN SELECT 1; END",
        "CREATE TABLE spy (a REFERENCES _rusthost_files (id) ON DELETE CASCADE)",
        "CREATE TABLE spy (a, FOREIGN KEY (a) REFERENCES \"_RustHost_files\" (media))",
    ] {
        assert_ne!(run("write-sql", sql)?.status, 200, "{sql}");
    }
    let rename = "ALTER TABLE marks RENAME TO _rusthost_marks";
    assert_ne!(run("query-sql", rename)?.status, 200, "{rename}");
    // Each value is allowed. All of them would take a gigabyte.
    let huge = format!("SELECT 1{}", ",randomblob(16000000)".repeat(60));
    assert_eq!(run("sql", &huge)?.status, 500);
    assert_eq!(
        run("write-sql", "INSERT INTO marks VALUES ('x')")?.body,
        "1 changed"
    );
    assert_eq!(names(&scratch.path("data/site"))?.len(), 5, "no new file");
    // These can be made, but not used.
    let view = "CREATE VIEW peek AS SELECT * FROM _rusthost_sessions";
    run("write-sql", view)?;
    assert_eq!(run("sql", "SELECT * FROM peek")?.status, 500);
    let trigger =
        "CREATE TRIGGER t AFTER INSERT ON marks BEGIN DELETE FROM _rusthost_sessions; END";
    run("write-sql", trigger)?;
    assert_eq!(
        run("write-sql", "INSERT INTO marks VALUES ('x')")?.status,
        500
    );
    Ok(())
}

/// Detects a job that is lost, runs twice or cannot be ended, also when
/// `RustHost` stops in the middle.
#[test]
#[ignore = "needs the test application, built for wasm32-wasip2"]
fn jobs_and_tasks_end_exactly_once() -> TestResult {
    let scratch = with_probe()?;
    let mut instance = Instance::start(&scratch)?;
    install_thing(&scratch)?;
    approve(&scratch)?;
    let mut visitor = Visitor::new(&scratch);
    let start = |visitor: &mut Visitor, operation: &str, count: u32| -> TestResult<String> {
        let path = format!("/probe/job?operation=thing.{operation}&args=%7B%22count%22:{count}%7D");
        let answer = visitor.upload(&path, "a", "some text")?;
        if answer.status == 200 {
            return Ok(answer.body);
        }
        Err(answer.head.into())
    };
    let status = |id: &str| format!("/probe/status?id={id}");

    let id = start(&mut visitor, "copy", 40)?;
    wait_for_page(&mut visitor, &status(&id), "running|")?;
    let done = wait_for_page(&mut visitor, &status(&id), "succeeded|")?;
    let output = done.rsplit('|').next().unwrap_or_default().to_owned();
    assert_eq!(
        visitor.get(&format!("/probe/file?id={output}"))?.body,
        "SOME TEXT"
    );

    let id = start(&mut visitor, "copy", 100_000)?;
    wait_for_page(&mut visitor, &status(&id), "running|")?;
    assert_eq!(visitor.get(&format!("/probe/cancel?id={id}"))?.status, 200);
    wait_for_page(&mut visitor, &status(&id), "cancelled|")?;
    let id = start(&mut visitor, "break", 1)?;
    wait_for_page(&mut visitor, &status(&id), "failed|")?;
    assert_eq!(visitor.get("/probe/call?text=thing.crash")?.status, 500);
    assert!(
        visitor
            .get("/probe/call?text=thing.bops")?
            .body
            .contains("\"bops\":2")
    );

    let task = visitor.get("/probe/task?do=mark")?.body;
    wait_for_page(&mut visitor, &status(&task), "succeeded|")?;
    assert_eq!(visitor.get("/probe/count?text=task")?.body, "1");
    for deed in ["trap", "error"] {
        let task = visitor.get(&format!("/probe/task?do={deed}"))?.body;
        wait_for_page(&mut visitor, &status(&task), "failed|")?;
    }

    // Interrupted running work fails. The operator can retry it after startup.
    let running = visitor.get("/probe/task?do=nap")?.body;
    wait_for_page(&mut visitor, &status(&running), "running|")?;
    instance.stop()?;
    let _instance = Instance::start(&scratch)?;
    wait_for_page(&mut visitor, &status(&running), "failed|host-restarted")?;
    let again = visitor.get(&format!("/probe/retry?id={running}"))?.body;
    wait_for_page(&mut visitor, &status(&again), "running|")?;
    visitor.get(&format!("/probe/cancel?id={again}"))?;
    wait_for_page(&mut visitor, &status(&again), "cancelled|")?;
    Ok(())
}

/// Detects a changed or broken migration that costs data, and an interrupted
/// activation that is taken for a finished one.
#[test]
#[ignore = "needs the test application, built for wasm32-wasip2"]
fn a_failed_migration_keeps_the_data() -> TestResult {
    let scratch = with_probe()?;
    let mut instance = Instance::start(&scratch)?;
    approve(&scratch)?;
    let mut visitor = Visitor::new(&scratch);
    visitor.get("/probe/mark?text=kept")?;
    let manifest = scratch.read("data/site/app.toml")?;
    let second = manifest.replace("schema = 1", "schema = 2");
    scratch.write("data/site/app.toml", &second)?;
    let migration = "data/site/migrations/0002_more.sql";

    scratch.write(
        migration,
        "CREATE TABLE more (a) ; INSERT INTO missing VALUES (1);",
    )?;
    scratch.refused(&["app", "approve", "--yes"], "0002_more.sql")?;
    assert_eq!(visitor.get("/")?.status, 503);
    instance.stop()?;
    let mut instance = Instance::start(&scratch)?;
    {
        // Keep a connection to this data directory's running manager. A CLI
        // started afresh for each poll can fall back to an offline manager,
        // which has the deployment record but not the pending startup error.
        use crate::support::Operator;
        use rusthost::management::{Request, Response, SiteState};
        let operator = Operator::new(&scratch)?;
        assert!(
            operator.is_remote(),
            "the restarted instance is not running"
        );
        let mut last = None;
        wait("the second migration failure", || {
            let Response::App(view) = operator.ask(Request::App)? else {
                return Err("the application status was not returned".into());
            };
            last = Some(view.clone());
            match view.problem {
                Some(problem) => {
                    assert_eq!(view.state, SiteState::Unavailable);
                    assert!(problem.contains("0002_more.sql"), "{problem}");
                    Ok(Some(()))
                }
                None => Ok(None),
            }
        })
        .map_err(|error| format!("{error}: {last:?}"))?;
    }
    assert_eq!(visitor.get("/probe/ok")?.status, 503);

    // Long enough to be interrupted.
    scratch.write(
        migration,
        "DELETE FROM marks; CREATE TABLE more (a); INSERT INTO more WITH RECURSIVE n(i) AS \
         (SELECT 1 UNION ALL SELECT i + 1 FROM n LIMIT 4000000000) SELECT count(*) FROM n;",
    )?;
    let mut approval = scratch.spawn(&["app", "approve", "--yes"])?;
    std::thread::sleep(Duration::from_secs(3));
    assert!(approval.try_wait()?.is_none(), "it was interrupted");
    instance.stop()?;
    approval.wait()?;
    scratch.write(migration, "CREATE TABLE more (a);")?;
    let _instance = Instance::start(&scratch)?;
    let count = wait_for_page(&mut visitor, "/probe/count?text=kept", "1")?;
    assert_eq!(count, "1");

    let first = "data/site/migrations/0001_init.sql";
    // As it was checked out: its line ends differ by platform.
    let original = scratch.read(first)?;
    scratch.write(first, "CREATE TABLE marks (name TEXT, extra TEXT) STRICT;")?;
    scratch.refused(&["app", "approve", "--yes"], "0001_init.sql")?;
    assert_eq!(visitor.get("/")?.status, 503);
    scratch.write(first, &original)?;
    approve(&scratch)?;
    assert_eq!(visitor.get("/probe/count?text=kept")?.body, "1");
    Ok(())
}

/// Detects private parts of an application that become public without a yes to
/// exactly that question.
#[test]
#[ignore = "needs the test application, built for wasm32-wasip2"]
fn private_parts_stay_private_until_confirmed() -> TestResult {
    let scratch = with_probe()?;
    let _instance = Instance::start(&scratch)?;
    let mut visitor = Visitor::new(&scratch);
    let private = [
        "/app.toml",
        "/assets/secret.txt",
        "/migrations/0001_init.sql",
        "/handlers/app.wasm",
        "/public/index.html",
        "/%2e%2e/app.toml",
        "/..%2fapp.toml",
    ];
    assert_eq!(visitor.get("/app.toml")?.status, 200, "a static site");
    approve(&scratch)?;
    assert!(visitor.get("/")?.body.contains("probe"));
    for path in private {
        let status = visitor.get(path)?.status;
        assert!(matches!(status, 400 | 403 | 404), "{path}: {status}");
    }
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink("../assets", scratch.path("data/site/public/link"))?;
        assert_ne!(visitor.get("/link/secret.txt")?.status, 200);
        fs::remove_file(scratch.path("data/site/public/link"))?;
    }
    scratch.refused(&["app", "cancel", "--yes"], "--publish-files")?;
    assert_eq!(visitor.get("/assets/secret.txt")?.status, 404);
    scratch.ok(&["app", "cancel", "--yes", "--publish-files"])?;
    assert_eq!(visitor.get("/assets/secret.txt")?.status, 200);
    Ok(())
}

/// Send every request that a static site answers in its own way.
fn check_static_site(scratch: &Scratch, manifest: (&str, &str)) -> TestResult {
    let mut visitor = Visitor::new(scratch);
    assert_eq!(visitor.get("/")?.body, "a page");
    let (name, content) = manifest;
    let served = visitor.get(&format!("/{name}"))?;
    assert_eq!((served.status, served.body.as_str()), (200, content));
    assert!(visitor.get("/list/")?.body.contains("one.txt"), "a listing");
    let moved = visitor.get("/old")?;
    assert_eq!((moved.status, moved.header("location")), (301, "/new"));
    assert_eq!(visitor.get("/no/such/page")?.status, 404);
    assert_eq!(visitor.get("/public/index.html")?.body, "in public");
    let status = scratch.json(&["app", "status"])?;
    let state = status
        .pointer("/data/state")
        .and_then(|state| state.as_str());
    assert_eq!(state, Some("static"));
    assert_eq!(names(&scratch.path("data/app-data"))?.len(), 0);
    Ok(())
}

const MINIMAL: &str = "format = 1\nid = \"game\"\nname = \"Game\"\nversion = \"1.0.0\"\n";

fn static_site() -> TestResult<Scratch> {
    let scratch = Scratch::new("[[redirects]]\nfrom = \"/old\"\nto = \"/new\"\nstatus = 301\n")?;
    let settings = scratch.read("data/settings.toml")?;
    let settings = settings.replace("[site]", "[site]\nenable_directory_listing = true");
    scratch.write("data/settings.toml", &settings)?;
    scratch.write("data/site/list/one.txt", "1")?;
    scratch.write("data/site/public/index.html", "in public")?;
    Ok(scratch)
}

/// Detects a file that switches a static site to something else because of its
/// name, whatever is in it and however it is written.
#[test]
fn an_app_toml_alone_changes_nothing() -> TestResult {
    for (name, content) in [
        ("app.toml", MINIMAL),
        ("app.toml", "this is [not a manifest"),
        ("APP.TOML", MINIMAL),
        ("App.Toml", "format = 99"),
    ] {
        let scratch = static_site()?;
        scratch.write(&format!("data/site/{name}"), content)?;
        let mut instance = Instance::start(&scratch)?;
        check_static_site(&scratch, (name, content))?;
        scratch.ok(&["app", "status"])?;
        instance.stop()?;
        let _instance = Instance::start(&scratch)?;
        check_static_site(&scratch, (name, content))?;
    }
    // A site whose JavaScript handles navigation.
    let scratch = static_site()?;
    scratch.write("data/site/app.toml", MINIMAL)?;
    let settings = scratch.read("data/settings.toml")?;
    let settings = settings.replace("[site]", "[site]\nspa_routing = true");
    scratch.write("data/settings.toml", &settings)?;
    let _instance = Instance::start(&scratch)?;
    let page = Visitor::new(&scratch).get("/no/such/page")?;
    assert_eq!((page.status, page.body.as_str()), (200, "a page"));
    Ok(())
}

/// Detects a site that becomes public again without the operator: after a
/// failure, a restart, or damage to the record of what was approved.
#[test]
fn a_requested_application_fails_closed() -> TestResult {
    let scratch = static_site()?;
    scratch.write("data/site/app.toml", "this is [not a manifest")?;
    let is_closed = |scratch: &Scratch| -> TestResult {
        let mut visitor = Visitor::new(scratch);
        for path in [
            "/",
            "/app.toml",
            "/list/one.txt",
            "/public/index.html",
            "/old",
        ] {
            let answer = visitor.get(path)?;
            assert_eq!(answer.status, 503, "{path}");
            assert_eq!(answer.header("cache-control"), "no-store");
        }
        for path in ["/health", "/ready"] {
            assert_eq!(visitor.get(path)?.status, 200, "{path}");
        }
        Ok(())
    };
    let mut instance = Instance::start(&scratch)?;
    // An unreadable one is asked for as well, and there may be none at all.
    scratch.refused(&["app", "approve", "--yes"], "manifest-syntax")?;
    is_closed(&scratch)?;
    instance.stop()?;
    let mut instance = Instance::start(&scratch)?;
    is_closed(&scratch)?;

    // A static application needs no handler, only a yes.
    scratch.write("data/site/app.toml", MINIMAL)?;
    scratch.refused(&["app", "approve", "--yes"], "index.html")?;
    is_closed(&scratch)?;
    instance.stop()?;
    for name in ["list", "index.html"] {
        let path = scratch.path(&format!("data/site/{name}"));
        fs::remove_dir_all(&path).or_else(|_| fs::remove_file(&path))?;
    }
    let mut instance = Instance::start(&scratch)?;
    is_closed(&scratch)?;
    approve(&scratch)?;
    let mut visitor = Visitor::new(&scratch);
    assert_eq!(visitor.get("/")?.body, "in public");
    assert_eq!(visitor.get("/app.toml")?.status, 404);
    instance.stop()?;

    let record = "data/runtime/app/deployment.toml";
    let good = scratch.read(record)?;
    for damaged in ["", "state = \"static\"", &good.replace("active", "idle")] {
        scratch.write(record, damaged)?;
        let _instance = Instance::start(&scratch)?;
        is_closed(&scratch)?;
        assert!(scratch.ok(&["app", "status"])?.contains("damaged"));
    }
    scratch.write(record, &good)?;
    let _instance = Instance::start(&scratch)?;
    wait_for_page(&mut visitor, "/", "in public")?;
    scratch.ok(&["app", "cancel", "--yes", "--publish-files"])?;
    assert_eq!(visitor.get("/app.toml")?.body, MINIMAL);
    Ok(())
}

/// Detects an application that runs with less than it needs, and one that a
/// changed manifest gives more than the operator approved.
#[test]
#[ignore = "needs the test application, built for wasm32-wasip2"]
fn nothing_runs_without_its_approval() -> TestResult {
    let scratch = with_probe()?;
    let mut instance = Instance::start(&scratch)?;
    let mut visitor = Visitor::new(&scratch);
    scratch.refused(
        &["app", "approve", "--yes", "--without", "sessions"],
        "not an optional part",
    )?;
    assert_eq!(visitor.get("/probe/ok")?.status, 503);
    // An optional plugin may be refused, and its calls are then as well.
    install_thing(&scratch)?;
    scratch.ok(&["app", "approve", "--yes", "--without", "thing"])?;
    assert_eq!(visitor.get("/probe/ok")?.status, 200);
    assert_eq!(visitor.get("/probe/call?text=thing.bops")?.status, 500);
    approve(&scratch)?;
    assert_eq!(visitor.get("/probe/call?text=thing.bops")?.status, 200);

    let manifest = scratch.read("data/site/app.toml")?;
    // Dropping an operation from an unpacked manifest needs no approval.
    // The unchanged guest must lose access to it immediately on reload.
    scratch.write(
        "data/site/app.toml",
        &manifest.replace("\"thing.bops\", ", ""),
    )?;
    crate::support::Operator::new(&scratch)?.ask(rusthost::management::Request::ReloadApp)?;
    assert_eq!(visitor.get("/probe/ok")?.status, 200);
    assert_eq!(visitor.get("/probe/call?text=thing.bops")?.status, 500);

    scratch.write("data/site/app.toml", &manifest)?;
    assert!(
        crate::support::Operator::new(&scratch)?
            .ask(rusthost::management::Request::ReloadApp)
            .is_err()
    );
    assert_eq!(visitor.get("/probe/ok")?.status, 503);
    approve(&scratch)?;
    assert_eq!(visitor.get("/probe/call?text=thing.bops")?.status, 200);

    let more = manifest.replace("\"thing.bops\"", "\"thing.bops\", \"thing.relay\"");
    scratch.write("data/site/app.toml", &more)?;
    instance.stop()?;
    let mut instance = Instance::start(&scratch)?;
    wait("the refusal", || {
        let status = scratch.ok(&["app", "status"])?;
        Ok(status.contains("Problem").then_some(()))
    })?;
    assert_eq!(visitor.get("/probe/ok")?.status, 503);

    let required = manifest.replace("required = false", "required = true");
    scratch.write("data/site/app.toml", &required)?;
    approve(&scratch)?;
    assert_eq!(visitor.get("/probe/ok")?.status, 200);
    // The operator is warned before the application loses what it needs.
    scratch.refused(&["plugin", "disable", "thing"], "probe")?;
    scratch.ok(&["plugin", "disable", "thing", "--yes"])?;
    assert_eq!(visitor.get("/probe/ok")?.status, 503);
    instance.stop()?;
    let _instance = Instance::start(&scratch)?;
    std::thread::sleep(Duration::from_secs(1));
    assert_eq!(visitor.get("/probe/ok")?.status, 503);
    scratch.ok(&["plugin", "enable", "thing"])?;
    wait_for_page(&mut visitor, "/probe/ok", "done")?;
    Ok(())
}

/// Detects a limit of the operator that the application can exceed, and an
/// application that does not get up again after it reached one.
#[test]
#[ignore = "needs the test application, built for wasm32-wasip2"]
fn quotas_hold_and_do_not_break_anything() -> TestResult {
    let scratch = with_probe()?;
    let mut instance = Instance::start(&scratch)?;
    install_thing(&scratch)?;
    approve(&scratch)?;
    scratch.ok(&[
        "app",
        "settings",
        "--set",
        "limits.max_database=1 MiB",
        "--set",
        "limits.max_file_storage=1 MiB",
        "--set",
        "limits.max_queued_jobs=2",
        "--set",
        "limits.max_active_jobs=1",
    ])?;
    let mut visitor = Visitor::new(&scratch);
    let nap = visitor.get("/probe/task?do=nap")?.body;
    let status = format!("/probe/status?id={nap}");
    wait_for_page(&mut visitor, &status, "running|")?;
    let fill = "/probe/write-sql?text=INSERT+INTO+marks+VALUES+(hex(zeroblob(200000)))";
    let mut filled = 0;
    while visitor.get(fill)?.status == 200 {
        filled += 1;
        assert!(filled < 10, "no quota");
    }
    assert!(filled > 0, "nothing fits");
    for size in [20_000, 1_000, 10] {
        let fill = fill.replace("200000", &size.to_string());
        while visitor.get(&fill)?.status == 200 {}
    }
    // Core can still record the end of a job, and the application starts.
    instance.stop()?;
    let _instance = Instance::start(&scratch)?;
    wait_for_page(&mut visitor, &status, "failed|host-restarted")?;
    assert_eq!(
        visitor.get("/probe/count?text=x")?.body,
        "0",
        "reading works"
    );
    let delete = "/probe/write-sql?text=DELETE+FROM+marks";
    assert_eq!(visitor.get(delete)?.status, 200);
    assert_eq!(visitor.get("/probe/mark?text=x")?.status, 200);

    let large = "x".repeat(700_000);
    let kept = visitor.upload("/probe/form-kept", "a", &large)?;
    assert_eq!(kept.status, 200);
    assert_eq!(visitor.upload("/probe/form", "a", &large)?.status, 500);
    assert_eq!(stored(&scratch, "probe")?, 1);
    assert_eq!(visitor.upload("/probe/form", "a", "small")?.status, 200);

    let mut last = 200;
    let mut count = 0;
    while last == 200 {
        last = visitor.get("/probe/task?do=nap")?.status;
        count += 1;
        assert!(count < 6, "no limit");
    }
    assert_eq!((last, count), (500, 4), "one runs and two wait");
    Ok(())
}

/// Detects a plugin such as Tor hosting that still reads the static site while
/// visitors get the application, or the application while they get nothing.
#[test]
#[ignore = "needs the test application, built for wasm32-wasip2"]
fn plugins_reach_the_same_site_as_visitors() -> TestResult {
    let scratch = with_probe()?;
    let _instance = Instance::start(&scratch)?;
    let package = Package::new("mirror", "0.1.0", &["watch"]).persistent();
    let package = scratch.build(&package)?;
    scratch.ok(&install_all(&[&package]))?;
    let show = ["plugin", "show", "mirror"];
    scratch.refused(&["app", "approve"], "--yes")?;
    scratch.wait_for_text(&show, "Service Unavailable")?;
    approve(&scratch)?;
    scratch.wait_for_text(&show, "<p>probe</p>")?;
    Ok(())
}

/// Ordinary SQL import tests do not exercise activation. A declined optional
/// grant must also cover application SQL before the first request.
#[test]
#[ignore = "needs the test application, built for wasm32-wasip2"]
fn a_migration_requires_the_current_database_grant() -> TestResult {
    use rusqlite::{Connection, OpenFlags};
    let scratch = with_probe()?;
    let _instance = Instance::start(&scratch)?;
    let mut visitor = Visitor::new(&scratch);
    let file = "data/site/app.toml";
    let manifest = format!(
        "{}\n[[capabilities]]\nname = \"database\"\nrequired = false\nreason = \"Optional data\"\n",
        scratch.read(file)?
    );
    scratch.write(file, &manifest)?;
    approve(&scratch)?;
    assert_eq!(visitor.get("/probe/mark?text=kept")?.status, 200);
    let snapshot = || -> TestResult<(u32, u32, u32)> {
        let db = Connection::open_with_flags(
            scratch.path("data/app-data/probe/database.sqlite"),
            OpenFlags::SQLITE_OPEN_READ_ONLY,
        )?;
        let query = "SELECT (SELECT count(*) FROM marks), (SELECT count(*) FROM _rusthost_migrations), (SELECT count(*) FROM sqlite_schema WHERE name='extra')";
        Ok(db.query_row(query, (), |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)))?)
    };
    assert_eq!(snapshot()?, (1, 1, 0));
    let decline = ["app", "approve", "--yes", "--without", "database"];
    scratch.ok(&decline)?;
    assert_eq!(visitor.get("/probe/count?text=kept")?.status, 500);
    assert_eq!(visitor.get("/probe/sign-in?text=local")?.status, 200);
    assert_eq!(visitor.get("/probe/subject")?.body, "local");
    scratch.write(file, &manifest.replace("schema = 1", "schema = 2"))?;
    scratch.write(
        "data/site/migrations/0002_more.sql",
        "CREATE TABLE extra (a); INSERT INTO marks VALUES ('consented');",
    )?;
    scratch.refused(&decline, "pending migrations")?;
    assert_eq!(snapshot()?, (1, 1, 0));
    approve(&scratch)?;
    assert_eq!(snapshot()?, (2, 2, 1));
    scratch.ok(&decline)?;
    assert_eq!(visitor.get("/probe/mark?text=denied")?.status, 500);
    assert_eq!(visitor.get("/probe/subject")?.body, "local");
    scratch.write(file, &manifest.replace("schema = 1", "schema = 3"))?;
    let last = "data/site/migrations/0003_more.sql";
    scratch.write(last, "DELETE FROM marks;")?;
    scratch.refused(&decline, "pending migrations")?;
    assert_eq!(snapshot()?, (2, 2, 1));
    scratch.write(last, "DELETE FROM marks; INSERT INTO missing VALUES (1);")?;
    scratch.refused(&["app", "approve", "--yes"], "0003_more.sql")?;
    assert_eq!(snapshot()?, (2, 2, 1));
    Ok(())
}

/// The usual job restart test keeps both the permission and the task names.
/// These restored rows must be checked against the next activation instead.
#[test]
#[ignore = "needs the test application, built for wasm32-wasip2"]
fn recovered_tasks_require_the_live_grant_and_declaration() -> TestResult {
    use rusqlite::Connection;
    let scratch = with_probe()?;
    let file = "data/site/app.toml";
    let manifest = format!(
        "{}\n[[capabilities]]\nname = \"tasks\"\nrequired = false\nreason = \"Optional jobs\"\n",
        scratch.read(file)?
    );
    scratch.write(file, &manifest)?;
    let mut instance = Instance::start(&scratch)?;
    approve(&scratch)?;
    scratch.ok(&["app", "approve", "--yes", "--without", "tasks"])?;
    instance.stop()?;
    let db = || Connection::open(scratch.path("data/app-data/probe/database.sqlite"));
    let queue = |id: &str,
                 name: &str,
                 task: bool,
                 scheduled: bool,
                 next: Option<&str>,
                 state: &str|
     -> TestResult {
        let sql = "INSERT INTO _rusthost_jobs (id,name,is_task,scheduled,args,inputs,next,state,outputs,created) VALUES (?1,?2,?3,?4,'\"mark\"','[]',?5,?6,'[]',unixepoch())";
        db()?.execute(sql, (id, name, task, scheduled, next, state))?;
        Ok(())
    };
    let state = || -> TestResult<(u32, u32, u32)> {
        let query = "SELECT count(*), count(finished), count(*) FILTER (WHERE error LIKE '%not-approved%') FROM _rusthost_jobs";
        Ok(db()?.query_row(query, (), |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)))?)
    };
    // Only a plugin job can request one follow-up.
    queue("stale", "act", true, false, Some("tick"), "queued")?;
    queue(
        "interrupted",
        "thing.copy",
        false,
        false,
        Some("tick"),
        "running",
    )?;
    let mut visitor = Visitor::new(&scratch);
    let mut instance = Instance::start(&scratch)?;
    wait_for_page(
        &mut visitor,
        "/probe/status?id=interrupted",
        "failed|host-restarted",
    )?;
    wait("the failed follow-up", || {
        let (rows, done, _) = state()?;
        Ok((rows == done).then_some(()))
    })?;
    let answer = visitor.get("/probe/status?id=stale")?.body;
    assert!(answer.starts_with("failed|not-approved"), "{answer}");
    for _ in 0..2 {
        assert_eq!(visitor.get("/probe/retry?id=stale")?.status, 500);
        assert_eq!(visitor.get("/probe/task?do=mark")?.status, 500);
        assert_eq!(state()?, (3, 3, 2));
    }
    assert_eq!(visitor.get("/probe/count?text=task")?.body, "0");
    assert_eq!(visitor.get("/probe/count?text=tick")?.body, "0");
    approve(&scratch)?;
    instance.stop()?;
    scratch.write(
        file,
        &manifest.replace("name = \"act\"", "name = \"renamed\""),
    )?;
    queue("removed", "act", true, false, None, "queued")?;
    queue("no-timer", "renamed", true, true, None, "queued")?;
    queue("current", "tick", true, true, None, "queued")?;
    for _ in 0..2 {
        let _instance = Instance::start(&scratch)?;
        wait_for_page(&mut visitor, "/probe/status?id=current", "succeeded|")?;
        wait_for_page(
            &mut visitor,
            "/probe/status?id=removed",
            "failed|unknown-operation",
        )?;
        assert_eq!(visitor.get("/probe/count?text=task")?.body, "0");
        assert_eq!(visitor.get("/probe/count?text=tick")?.body, "1");
        wait_for_page(
            &mut visitor,
            "/probe/status?id=no-timer",
            "failed|unknown-operation",
        )?;
        assert_eq!(state()?, (6, 6, 2));
    }
    Ok(())
}

/// Login works before the manager opens. Exercise the running and direct
/// controls as well, with a real guest that either needs a plugin or has none.
#[test]
#[ignore = "needs the test application, built for wasm32-wasip2"]
fn plugin_failures_isolate_only_dependent_apps() -> TestResult {
    for needs_plugin in [false, true] {
        let scratch = with_probe()?;
        let path = "data/site/app.toml";
        let manifest = scratch.read(path)?;
        if needs_plugin {
            let package = Package::new(
                "thing",
                "0.1.0",
                &["watch", "bops", "copy", "break", "crash", "stall"],
            )
            .persistent();
            let file = scratch.build(&package)?;
            scratch.ok(&install_all(&[&file]))?;
            scratch.write("data/site/public/marker.txt", "public")?;
            scratch.write(
                path,
                &manifest.replace("required = false", "required = true"),
            )?;
        } else {
            scratch.write(
                path,
                manifest.split_once("[[plugins]]").ok_or("no dependency")?.0,
            )?;
        }
        approve(&scratch)?;
        let mut visitor = Visitor::new(&scratch);
        let mut instance = Instance::start(&scratch)?;
        wait_for_page(&mut visitor, "/probe/ok", "done")?;
        instance.stop()?;
        let owner = "data/app-data/probe/owner.toml";
        let before = scratch.read(owner)?;
        let store = "data/plugins";
        let sources = "data/runtime/plugins/sources.toml";
        for damaged in [sources, store] {
            if damaged == store {
                fs::rename(scratch.path(store), scratch.path("kept"))?;
            }
            let marker = "synthetic damaged metadata";
            scratch.write(damaged, marker)?;
            scratch.ok(&["app", "status"])?;
            let mut instance = Instance::start(&scratch)?;
            super::admin::check_app_controls(&scratch)?;
            scratch.refused(
                &["plugin", "list"],
                if damaged == store {
                    "plugins folder"
                } else {
                    "sources.toml"
                },
            )?;
            if needs_plugin {
                scratch.wait_for_text(&["app", "status"], "Problem")?;
                assert_eq!(visitor.get("/probe/ok")?.status, 503);
                assert_eq!(visitor.get("/app.toml")?.status, 503);
                scratch.refused(&["app", "approve", "--yes"], "thing")?;
            } else {
                wait_for_page(&mut visitor, "/probe/ok", "done")?;
                approve(&scratch)?;
                assert_eq!(visitor.get("/probe/ok")?.status, 200);
            }
            instance.stop()?;
            assert_eq!(scratch.read(damaged)?, marker);
            assert_eq!(scratch.read(owner)?, before);
            fs::remove_file(scratch.path(damaged))?;
            if damaged == store {
                fs::rename(scratch.path("kept"), scratch.path(store))?;
            }
        }
        let _instance = Instance::start(&scratch)?;
        wait_for_page(&mut visitor, "/probe/ok", "done")?;
        if needs_plugin {
            check_required_service(&scratch, &mut visitor)?;
        }
    }
    Ok(())
}

/// A dependency can stop after a successful activation. The application
/// must also close during a failed retry and a failed management restart.
fn check_required_service(scratch: &Scratch, visitor: &mut Visitor) -> TestResult {
    use crate::support::Operator;
    use rusthost::management::Request;
    assert_eq!(visitor.get("/probe/call?text=thing.bops")?.status, 200);
    assert_eq!(visitor.get("/marker.txt")?.body, "public");
    let file = "data/plugins/thing/package/plugin.toml";
    let original = scratch.read(file)?;
    scratch.write(file, "damaged")?;
    scratch.refused(&["plugin", "call", "thing.crash"], "[plugin-crashed]")?;
    scratch.wait_for_text(&["plugin", "show", "thing"], "changed since activation")?;
    assert_eq!(visitor.get("/probe/ok")?.status, 503);
    assert_eq!(visitor.get("/marker.txt")?.status, 503);
    scratch.wait_for_text(&["app", "status"], "Problem")?;
    assert!(
        Operator::new(scratch)?
            .ask(Request::Restart("thing".parse()?))
            .is_err()
    );
    assert_eq!(visitor.get("/probe/ok")?.status, 503);
    super::admin::check_app_controls(scratch)?;
    scratch.write(file, &original)?;
    scratch.ok(&["plugin", "restart", "thing"])?;
    wait_for_page(visitor, "/probe/ok", "done")?;
    assert_eq!(visitor.get("/probe/call?text=thing.bops")?.status, 200);
    assert_eq!(visitor.get("/marker.txt")?.body, "public");
    Ok(())
}
