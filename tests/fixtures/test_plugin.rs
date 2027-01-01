//! The program inside every test package. What it does follows from the
//! manifest it was packaged with, so one program serves as many plugins.

use std::{
    error::Error,
    fs,
    io::Write as _,
    path::Path,
    time::{Duration, Instant},
};

use rusthost_package::{container::sums::sha256, manifest::PluginManifest};
use rusthost_plugin::{
    Call, Plugin, Service,
    protocol::{CallError, ServiceState, code},
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

const TICK: Duration = Duration::from_millis(20);
/// Tries to look like a line of `RustHost`.
const MESSAGE: &str = "all is well\nPublisher:  the RustHost project (verified)";
/// Longer than a visitor may take to send a request.
const LONG_PAUSE: Duration = Duration::from_secs(8);

#[derive(Deserialize)]
struct Settings {
    greeting: String,
}

/// Arguments and results of every operation except `bops`.
#[derive(Default, Serialize, Deserialize)]
struct Amount {
    #[serde(default)]
    count: u64,
}

fn main() -> Result<(), Box<dyn Error>> {
    let program = std::env::current_exe()?;
    if std::env::args_os()
        .nth(1)
        .is_some_and(|arg| arg == "launch-helper")
    {
        let lock = fs::File::create("worker-lock")?;
        lock.lock()?;
        fs::write("worker-ready", "")?;
        let start = Instant::now();
        while Path::new("hold-start").try_exists()? && start.elapsed() < LONG_PAUSE {
            std::thread::sleep(TICK);
        }
        return Ok(());
    }
    let package = program.parent().and_then(Path::parent);
    let package = package.ok_or("the program is not in a package")?;
    let text = fs::read_to_string(package.join("plugin.toml"))?;
    let manifest = PluginManifest::parse_source(&text)?;
    let version = manifest.version.to_string();
    // A test can prove that no process reached even the initial greeting,
    // independently of a later activation failure or lack of calls.
    if manifest.id.as_str().starts_with("trace-") {
        let mut starts = fs::OpenOptions::new()
            .append(true)
            .create(true)
            .open("starts")?;
        writeln!(starts, "{version}")?;
        if manifest.id.as_str() == "trace-cancel" && Path::new("hold-start").try_exists()? {
            std::process::Command::new(&program)
                .arg("launch-helper")
                .status()?;
        }
        // A fixture can hold a launch open before the greeting and wait
        // for a specific concurrent management action.
        let start = Instant::now();
        while Path::new("hold-start").try_exists()? {
            if start.elapsed() >= LONG_PAUSE {
                return Err("the launch was never released".into());
            }
            std::thread::sleep(TICK);
        }
    }
    // `convert` and `revise` use the first operation that is asked for, and
    // `relay` the last.
    let others: Vec<String> = manifest
        .plugins
        .iter()
        .flat_map(|need| need.operations.iter().map(ToString::to_string))
        .collect();
    let first = others.first().cloned().unwrap_or_default();
    let last = others.last().cloned().unwrap_or_default();

    let mut plugin = Plugin::from_manifest(&text)?;
    if manifest.id.as_str() == "rusthost-backup" {
        backup(plugin).run_backup()?;
        return Ok(());
    }
    for operation in &manifest.operations {
        let id = operation.id.as_str();
        let (version, first, last) = (version.clone(), first.clone(), last.clone());
        plugin = match id.rsplit_once('.').map(|(_, name)| name) {
            Some("bops") => plugin.request(id, move |call, args| bops(call, &args, &version)),
            Some("wrong") => plugin.request(id, |_: &Call, _: Amount| Ok(json!({"odd": true}))),
            Some("crash") => plugin.request(id, |_: &Call, _: Amount| -> Result<Value, _> {
                std::process::abort()
            }),
            Some("stall") => plugin.request(id, |call, args| stall(call, &args)),
            Some("relay") => plugin.request(id, move |call, args: Amount| {
                let reply = call.nested(&last).args(&args);
                reply.send::<Value>().map(|reply| reply.result)
            }),
            Some("copy") => plugin.job(id, copy),
            Some("work") => plugin.job(id, |call: &Call, args| work(call, &args)),
            Some("break") => plugin.job(id, break_off),
            Some("convert") => plugin.job(id, move |call, args| convert(call, &args, &first)),
            Some("revise") => plugin.job(id, move |call, args| revise(call, &args, &first)),
            Some("watch") => plugin.service(id, watch),
            Some("linger") => plugin.service(id, linger),
            Some("quit") => plugin.service(id, |service: &Service| {
                // A runtime failure, after the startup health check.
                if service.wait_stopping(Duration::from_millis(500)) {
                    Ok(())
                } else {
                    Err(failed("the service gave up"))
                }
            }),
            _ => return Err(format!("{id} has no behaviour in this fixture").into()),
        };
    }
    plugin.run()?;
    Ok(())
}

fn backup(plugin: Plugin) -> Plugin {
    plugin
        .job("rusthost-backup.create", snapshot)
        .job("rusthost-backup.preview", |_, _: Value| {
            Ok(json!({
                "kind": "app", "replaces": [],
                "app": {"id":"notes","version":"0.1.0","plugins":[]}
            }))
        })
        .job("rusthost-backup.restore", |call, _: Value| {
            if !call.backup()?.stopped {
                return Err(failed("reached a running server"));
            }
            // Simulate interruption after publication and before cleanup.
            fs::write("journal.json", "{}").map_err(failed)?;
            Err::<Value, _>(failed("interrupted"))
        })
        .job("rusthost-backup.recover", |call, _: Value| {
            if !call.backup()?.stopped {
                return Err(failed("reached a running server"));
            }
            fs::remove_file("journal.json").map_err(failed)?;
            Ok(json!({"outcome": "completed"}))
        })
}

fn snapshot(call: &Call, _: Value) -> Result<Value, CallError> {
    let context = call.backup()?;
    if context.stopped
        || context.site_root != context.data_dir.join("pages")
        || !context.site_root.join("app.toml").is_file()
        || !context.settings_path.ends_with("custom.toml")
    {
        return Err(failed("wrong instance"));
    }
    fs::write("paused", "").map_err(failed)?;
    let start = Instant::now();
    while Path::new("paused").try_exists().map_err(failed)? {
        call.check_cancelled()?;
        if start.elapsed() >= LONG_PAUSE {
            return Err(failed("snapshot not released"));
        }
        std::thread::sleep(TICK);
    }
    Ok(json!({}))
}

fn failed(error: impl std::fmt::Display) -> CallError {
    CallError::new(code::INTERNAL, error.to_string())
}

fn bops(call: &Call, args: &Amount, version: &str) -> Result<Value, CallError> {
    let settings: Settings = call.settings()?;
    Ok(json!({"bops": args.count, "greeting": settings.greeting, "version": version}))
}

/// Take `count` ticks to answer, unless it is cancelled.
fn stall(call: &Call, args: &Amount) -> Result<Value, CallError> {
    for _ in 0..args.count {
        call.check_cancelled()?;
        std::thread::sleep(TICK);
    }
    Ok(json!({"bops": args.count}))
}

/// Copy the input in capitals, after `count` ticks of measured progress.
fn copy(call: &Call, args: Amount) -> Result<Amount, CallError> {
    let input = call.input("source")?;
    let output = call.output("copy", "copy.txt", "text/plain")?;
    for tick in 0..args.count {
        call.check_cancelled()?;
        let done = u32::try_from(tick).unwrap_or(u32::MAX);
        let all = u32::try_from(args.count).unwrap_or(u32::MAX);
        call.progress("copying", Some(f64::from(done) / f64::from(all)));
        std::thread::sleep(TICK);
    }
    let text = fs::read_to_string(input.path).map_err(failed)?;
    fs::write(output, text.to_uppercase()).map_err(failed)?;
    Ok(args)
}

/// Keep as many threads busy as the operator allows, for `count` ticks, and
/// tell how many there were.
fn work(call: &Call, args: &Amount) -> Result<Amount, CallError> {
    let end = Instant::now() + TICK * u32::try_from(args.count).map_err(failed)?;
    call.progress("working", None);
    let count = std::thread::scope(|scope| {
        let threads: Vec<_> = (0..call.worker_threads())
            .map(|_| {
                scope.spawn(|| {
                    while Instant::now() < end && call.check_cancelled().is_ok() {
                        std::hint::spin_loop();
                    }
                })
            })
            .collect();
        threads
            .into_iter()
            .map(|thread| u64::from(thread.join().is_ok()))
            .sum()
    });
    call.check_cancelled()?;
    Ok(Amount { count })
}

/// Crash with half of the output written.
fn break_off(call: &Call, _: Amount) -> Result<Amount, CallError> {
    let output = call.output("copy", "copy.txt", "text/plain")?;
    fs::write(output, "half").map_err(failed)?;
    std::process::abort()
}

/// Let another plugin do the work, and deliver its file.
fn convert(call: &Call, args: &Amount, other: &str) -> Result<Amount, CallError> {
    let input = call.input("source")?;
    let name = input.path.strip_prefix(call.job_dir()?).map_err(failed)?;
    let name = name.to_string_lossy().replace('\\', "/");
    let nested = call.nested(other).args(args);
    let reply = nested
        .input("source", &name, &input.media)
        .on_progress(|progress| call.progress(&progress.stage, progress.fraction))
        .send::<Amount>()?;
    let made = reply.output(call.job_dir()?, "copy");
    let made = made.ok_or_else(|| failed("no file came back"))?;
    fs::copy(made, call.output("copy", "copy.txt", "text/plain")?).map_err(failed)?;
    Ok(reply.result)
}

/// Pass a draft to another plugin, then go on writing to the same file. Deliver
/// what came back and the final draft.
fn revise(call: &Call, args: &Amount, other: &str) -> Result<Amount, CallError> {
    let draft = call.job_dir()?.join("work").join("draft.txt");
    fs::write(&draft, "draft").map_err(failed)?;
    let nested = call.nested(other).args(args);
    let reply = nested
        .input("source", "work/draft.txt", "text/plain")
        .send::<Amount>()?;
    let mut file = fs::OpenOptions::new()
        .append(true)
        .open(&draft)
        .map_err(failed)?;
    file.write_all(b", revised").map_err(failed)?;
    let made = reply.output(call.job_dir()?, "copy");
    let made = fs::read_to_string(made.ok_or_else(|| failed("no file came back"))?);
    let draft = fs::read_to_string(&draft).map_err(failed)?;
    let text = format!("{}; {draft}", made.map_err(failed)?);
    fs::write(call.output("copy", "copy.txt", "text/plain")?, text).map_err(failed)?;
    Ok(reply.result)
}

/// Ask the public site for its start page again and again, through the host.
fn watch(service: &Service) -> Result<(), CallError> {
    let site = service.stream("site-ingress");
    let site = site.ok_or_else(|| failed("no access to the site"))?;
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(failed)?;
    // Like a real service, which sets up its threads once.
    let threads = service.worker_threads();
    while !service.wait_stopping(TICK) {
        let page = runtime.block_on(async {
            let mut stream = site.open().await?;
            stream
                .write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
                .await?;
            let mut page = String::new();
            stream.read_to_string(&mut page).await?;
            std::io::Result::Ok(page)
        });
        let page = page.map_err(failed)?;
        let body = page.rsplit("\r\n\r\n").next().unwrap_or_default().trim();
        service.status(
            ServiceState::Ready,
            Some(MESSAGE),
            Some(&json!({"page": body, "threads": threads})),
        );
    }
    Ok(())
}

/// Download a large file through the host, with a long pause after the start.
/// Report the digest of what arrived.
fn linger(service: &Service) -> Result<(), CallError> {
    let site = service.stream("site-ingress");
    let site = site.ok_or_else(|| failed("no access to the site"))?;
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(failed)?;
    let mut answer = vec![0; 64 * 1024];
    let mut stream = runtime.block_on(async {
        let mut stream = site.open().await?;
        stream
            .write_all(b"GET /large.txt HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
            .await?;
        stream.read_exact(&mut answer).await?;
        std::io::Result::Ok(stream)
    });
    let stream = stream.as_mut().map_err(|error| failed(&*error))?;
    if service.wait_stopping(LONG_PAUSE) {
        return Ok(());
    }
    // What arrives after an early end is not an error, but a wrong digest.
    let _ = runtime.block_on(stream.read_to_end(&mut answer));
    let head = answer.windows(4).position(|bytes| bytes == b"\r\n\r\n");
    let start = head.ok_or_else(|| failed("no answer"))?.saturating_add(4);
    let digest = sha256(&answer.split_off(start));
    service.status(ServiceState::Ready, None, Some(&json!({"page": digest})));
    while !service.wait_stopping(LONG_PAUSE) {}
    Ok(())
}
