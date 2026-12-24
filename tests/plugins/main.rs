//! Plugins end to end: packages are built, signed, installed and run through
//! the real command line, with and without a running instance.
//!
//! Keys, packages, sites and folders are made for each test and removed again.

mod support;

use std::path::Path;

use support::{Field as _, Instance, Package, Scratch, TestResult, catalogue_host, sign};

const UNSIGNED: [&str; 2] = ["--yes", "--trust-unverified"];

fn install_all<'a>(files: &[&'a str]) -> Vec<&'a str> {
    [&["plugin", "install"], files, &UNSIGNED].concat()
}

/// Detects a plugin that needs a change to core, an operation or a value that
/// passes unchecked, and an approval or a setting that is not respected.
#[test]
fn an_unknown_operation_works_and_only_as_declared() -> TestResult {
    let scratch = Scratch::new("")?;
    let thing = Package::new("thing", "0.1.0", &["bops", "wrong", "crash", "copy"]);
    let file = scratch.build(&thing)?;
    let file = file.as_str();
    scratch.ok(&["package", "inspect", file])?;

    // Nothing is installed without an answer to every question.
    scratch.refused(&["plugin", "install", file], "--trust-unverified")?;
    scratch.refused(&["plugin", "install", file, "--yes"], "--trust-unverified")?;
    scratch.refused(&["plugin", "call", "thing.bops"], "[not-installed]")?;
    scratch.ok(&["plugin", "install", file, "--yes", "--trust-unverified"])?;

    let answer = scratch.json(&["plugin", "call", "thing.bops", "--args", "{\"count\":3}"])?;
    assert_eq!(answer.text("/data/result/bops"), "3");
    assert_eq!(answer.text("/data/result/greeting"), "hello");
    let bops = ["plugin", "call", "thing.bops"];
    scratch.refused(&["plugin", "call", "thing.secret"], "[unknown-operation]")?;
    scratch.refused(
        &[&bops[..], &["--args", "{\"count\":-1}"]].concat(),
        "[invalid-arguments]",
    )?;
    scratch.refused(
        &[&bops[..], &["--args", "{\"size\":1}"]].concat(),
        "[invalid-arguments]",
    )?;
    scratch.refused(&["plugin", "call", "thing.wrong"], "[internal]")?;

    // A crash ends one call only.
    scratch.refused(&["plugin", "call", "thing.crash"], "[plugin-crashed]")?;
    scratch.ok(&bops)?;

    // Files go in and out, within the operator's limit.
    let input = scratch.write("note.txt", "small text")?;
    let input = format!("source={input}");
    let out = scratch.path("results");
    let copy = [
        "plugin",
        "call",
        "thing.copy",
        "--input",
        &input,
        "--out",
        &out,
    ];
    scratch.ok(&copy)?;
    assert_eq!(scratch.read("results/copy.txt")?, "SMALL TEXT");
    scratch.ok(&[
        "plugin",
        "settings",
        "thing",
        "--set",
        "limits.max_job_output=5 B",
    ])?;
    std::fs::remove_dir_all(&out)?;
    scratch.refused(&copy, "[limit-exceeded]")?;
    assert!(!std::path::Path::new(&out).join("copy.txt").exists());

    // Settings are checked, used and kept without the plugin.
    let settings = ["plugin", "settings", "thing", "--set"];
    scratch.refused(&[&settings[..], &["greeting="]].concat(), "greeting")?;
    scratch.ok(&[&settings[..], &["greeting=good day"]].concat())?;
    scratch.ok(&["plugin", "disable", "thing"])?;
    scratch.refused(&bops, "[disabled]")?;
    scratch.ok(&["plugin", "remove", "thing"])?;
    scratch.refused(&bops, "[not-installed]")?;
    scratch.ok(&["plugin", "install", file, "--yes", "--trust-unverified"])?;
    let answer = scratch.json(&bops)?;
    assert_eq!(answer.text("/data/result/greeting"), "good day");
    Ok(())
}

/// Detects calls between plugins that wait for a slot their own caller holds,
/// go around a limit or an approval, and dependencies that are ignored.
#[test]
fn plugins_use_each_other_within_shared_limits() -> TestResult {
    let scratch = Scratch::new("[plugins]\nmax_active_jobs = 1\nmax_call_depth = 1\n")?;
    let last = scratch.build(&Package::new("last", "0.1.0", &["bops", "copy"]))?;
    let middle = Package::new("middle", "0.1.0", &["relay", "convert"]);
    let middle = scratch.build(&middle.needs("last", &["copy", "bops"]))?;
    let first = Package::new("first", "0.1.0", &["relay"]).needs("middle", &["relay"]);
    let first = scratch.build(&first)?;

    scratch.refused(&install_all(&[&middle]), "last")?;
    // The order of the files does not matter.
    scratch.ok(&install_all(&[&first, &middle, &last]))?;

    // The only job slot belongs to the caller.
    let input = format!("source={}", scratch.write("note.txt", "small text")?);
    let out = scratch.path("results");
    let convert = [
        "plugin",
        "call",
        "middle.convert",
        "--input",
        &input,
        "--out",
        &out,
    ];
    scratch.ok(&convert)?;
    assert_eq!(scratch.read("results/copy.txt")?, "SMALL TEXT");
    scratch.refused(&["plugin", "call", "first.relay"], "[limit-exceeded]")?;

    // A new version that needs its own user would close a circle.
    let circle = Package::new("last", "0.1.1", &["bops", "copy"]).needs("first", &["relay"]);
    let circle = scratch.build(&circle)?;
    scratch.refused(&install_all(&[&circle]), "first")?;

    scratch.refused(&["plugin", "disable", "last"], "--yes")?;
    scratch.ok(&["plugin", "disable", "last", "--yes"])?;
    scratch.refused(&convert, "last")?;
    let plugins = scratch.json(&["plugin", "list"])?;
    assert_eq!(
        plugins.item("/data/plugins", "id", "middle").text("/state"),
        "unusable"
    );
    Ok(())
}

/// Detects a plugin that takes the site or its administration down, does not
/// come back after a crash, or runs one after the other what should overlap.
#[test]
fn an_instance_keeps_serving_whatever_its_plugins_do() -> TestResult {
    let scratch = Scratch::new("")?;
    scratch.write("data/site/index.html", "the start page")?;
    let watcher = Package::new("watcher", "0.1.0", &["watch", "bops", "crash"]).persistent();
    let watcher = scratch.build(&watcher)?;
    let one = scratch.build(&Package::new("one", "0.1.0", &["copy", "break"]))?;
    let two = scratch.build(&Package::new("two", "0.1.0", &["copy"]))?;
    let mut instance = Instance::start(&scratch)?;
    scratch.ok(&[&["plugin", "install", &watcher, &one, &two][..], &UNSIGNED].concat())?;

    // The page arrives through the private stream.
    let show = ["plugin", "show", "watcher"];
    let page = |page: &'static str| {
        scratch.wait_for(&show, move |shown| {
            shown.text("/data/status/data/page") == page
        })
    };
    page("the start page")?;
    scratch.refused(&["plugin", "call", "watcher.crash"], "[plugin-crashed]")?;
    assert_eq!(instance.get("/")?, "the start page");
    let shown = scratch.wait_for(&show, |shown| {
        shown.text("/data/plugin/state") == "running" && shown.text("/data/restarts") == "1"
    })?;
    assert_eq!(shown.text("/data/plugin/enabled"), "true");
    page("the start page")?;
    scratch.ok(&["plugin", "call", "watcher.bops"])?;

    // A crashed job fails, leaves no files and is not repeated.
    let input = format!("source={}", scratch.write("note.txt", "small text")?);
    let out = scratch.path("results");
    let broken = ["plugin", "call", "one.break", "--input", &input, "--out"];
    scratch.refused(&[&broken[..], &[&out]].concat(), "[plugin-crashed]")?;
    assert!(!Path::new(&out).join("copy.txt").exists());
    let jobs = scratch.json(&["job", "list"])?;
    let states: Vec<String> = jobs
        .list("/data")
        .iter()
        .map(|job| job.text("/state"))
        .collect();
    assert_eq!(states, ["failed"]);
    let left = std::fs::read_dir(scratch.path("data/runtime/jobs"))?;
    assert_eq!(left.count(), 0);
    let shown = scratch.json(&["plugin", "show", "one"])?;
    assert_eq!(shown.text("/data/plugin/state"), "idle");

    // Two plugins work at the same time, and everything else still answers.
    let long = |operation: &str| {
        let args = [
            "plugin",
            "call",
            operation,
            "--input",
            &input,
            "--args",
            "{\"count\":3000}",
            "--out",
            &out,
        ];
        scratch.spawn(&args)
    };
    let calls = [long("one.copy")?, long("two.copy")?];
    let jobs = scratch.wait_for(&["job", "list"], |jobs| {
        let jobs = jobs.list("/data");
        let working = jobs
            .iter()
            .filter(|job| job.text("/state") == "running" && job.text("/stage") == "copying");
        working.count() == 2
    })?;
    assert_eq!(instance.get("/")?, "the start page");
    for job in jobs.list("/data") {
        if job.text("/state") == "running" {
            scratch.ok(&["job", "cancel", &job.text("/id")])?;
        }
    }
    for call in calls {
        let output = call.wait_with_output()?;
        assert!(String::from_utf8_lossy(&output.stderr).contains("[cancelled]"));
    }

    // One data folder has one owner.
    scratch.refused(&["--headless"], "already")?;
    instance.stop()?;
    assert!(!scratch.is_answering(&instance));

    // A restart brings back what was enabled.
    let instance = Instance::start(&scratch)?;
    page("the start page")?;
    drop(instance);
    Ok(())
}

/// Detects a limit of the operator that does not reach a plugin with several
/// threads, or that lets more jobs start than it allows.
#[test]
fn an_operator_limits_threads_and_jobs() -> TestResult {
    let scratch = Scratch::new("")?;
    scratch.write("data/site/index.html", "the start page")?;
    let busy = scratch.build(&Package::new("busy", "0.1.0", &["work"]))?;
    let instance = Instance::start(&scratch)?;
    scratch.ok(&install_all(&[&busy]))?;

    let limit = |limit: &str| scratch.ok(&["plugin", "settings", "busy", "--set", limit]);
    for threads in ["1", "3"] {
        limit(&format!("limits.worker_threads={threads}"))?;
        let answer = scratch.json(&["plugin", "call", "busy.work", "--args", "{\"count\":1}"])?;
        assert_eq!(answer.text("/data/result/count"), threads);
    }
    limit("limits.worker_threads=1")?;
    for (allowed, expected) in [("1", (1, 1)), ("2", (2, 0))] {
        limit(&format!("limits.max_concurrent_jobs={allowed}"))?;
        let work = ["plugin", "call", "busy.work", "--args", "{\"count\":3000}"];
        let calls = [scratch.spawn(&work)?, scratch.spawn(&work)?];
        let jobs = scratch.wait_for(&["job", "list"], |jobs| {
            let jobs = jobs.list("/data");
            let count = |state| {
                jobs.iter()
                    .filter(|job| job.text("/state") == state)
                    .count()
            };
            (count("running"), count("queued")) == expected
        })?;
        assert_eq!(instance.get("/")?, "the start page");
        for job in jobs.list("/data") {
            if ["running", "queued"].contains(&job.text("/state").as_str()) {
                scratch.ok(&["job", "cancel", &job.text("/id")])?;
            }
        }
        for call in calls {
            let output = call.wait_with_output()?;
            assert!(String::from_utf8_lossy(&output.stderr).contains("[cancelled]"));
        }
    }
    Ok(())
}

/// Detects updates that come from the wrong publisher or with the wrong
/// content, lose the operator's data, or leave a broken version behind.
#[test]
fn a_signed_catalogue_installs_and_updates() -> TestResult {
    let host = catalogue_host()?;
    let scratch = Scratch::new("")?.trusting(&host);
    let (key, stranger) = (scratch.key("publisher.key")?, scratch.key("stranger.key")?);
    let publisher = key.public.clone();
    let release = |version: &str, operations: &[&str], serial: u64| -> TestResult<String> {
        let path = scratch.build(&Package::new("thing", version, operations))?;
        host.publish(&path, serial, &key)
    };
    release("0.1.0", &["bops"], 1)?;

    let add = [
        "source",
        "add",
        &host.url(),
        "--name",
        "test",
        "--yes",
        "--key",
    ];
    let check = ["plugin", "check-updates"];
    let other = stranger.public.clone();
    scratch.ok(&[&add[..], &[&other]].concat())?;
    scratch.refused(&check, "test")?;
    scratch.ok(&["source", "remove", "test"])?;
    scratch.ok(&[&add[..], &[&publisher]].concat())?;
    scratch.ok(&check)?;

    let bops = ["plugin", "call", "thing.bops"];
    let runs = |version: &str| -> TestResult {
        let answer = scratch.json(&bops)?;
        assert_eq!(answer.text("/data/result/version"), version);
        assert_eq!(answer.text("/data/result/greeting"), "good day");
        Ok(())
    };
    scratch.ok(&["plugin", "install", "thing", "--yes"])?;
    scratch.ok(&["plugin", "settings", "thing", "--set", "greeting=good day"])?;
    runs("0.1.0")?;

    // Looking for updates installs nothing.
    release("0.2.0", &["bops", "crash"], 2)?;
    scratch.ok(&check)?;
    runs("0.1.0")?;
    scratch.ok(&["plugin", "update", "--yes"])?;
    runs("0.2.0")?;

    // A version that does not start is undone.
    let broken = release("0.3.0", &["bops", "nonsense"], 3)?;
    scratch.ok(&check)?;
    scratch.refused(&["plugin", "update", "--yes"], "0.3.0")?;
    runs("0.2.0")?;

    // Content that is not what the publisher listed.
    let mut bytes = std::fs::read(&broken)?;
    let end = bytes.last_mut().ok_or("the package is empty")?;
    *end = end.wrapping_add(1);
    std::fs::write(&broken, bytes)?;
    scratch.refused(&["plugin", "update", "--yes"], "catalogue")?;

    // Another publisher cannot take the plugin over, signed or not.
    let foreign = scratch.build(&Package::new("thing", "0.4.0", &["bops"]))?;
    let install = ["plugin", "install", &foreign, "--yes", "--trust-unverified"];
    scratch.refused(&install, "publisher")?;
    sign(&foreign, &stranger)?;
    scratch.refused(
        &[&install[..], &["--trust-key", &other]].concat(),
        "publisher",
    )?;

    // An old catalogue is not accepted again.
    host.publish_again(2, &key)?;
    scratch.refused(&check, "older")?;
    runs("0.2.0")?;

    // What a plugin needs is shown first, and then comes from the same source.
    let user = Package::new("user", "0.1.0", &["relay"]).needs("helper", &["bops"]);
    host.publish(&scratch.build(&user)?, 4, &key)?;
    let helper = Package::new("helper", "0.1.0", &["bops"]);
    host.publish(&scratch.build(&helper)?, 5, &key)?;
    scratch.ok(&check)?;
    scratch.refused(&["plugin", "install", "user"], "helper")?;
    scratch.refused(&["plugin", "call", "helper.bops"], "[not-installed]")?;
    scratch.ok(&["plugin", "install", "user", "--yes"])?;
    scratch.ok(&["plugin", "call", "user.relay"])?;

    // The publisher moves to a new key, which counts once the operator says so.
    // Packages under the old key leave the catalogue.
    let site = Path::new(&broken).parent().ok_or("no folder")?;
    for entry in std::fs::read_dir(site)? {
        let path = entry?.path();
        if path.extension().is_some_and(|extension| extension == "rhp") {
            std::fs::remove_file(path)?;
        }
    }
    let moved = scratch.build(&Package::new("thing", "0.5.0", &["bops"]))?;
    host.publish(&moved, 6, &stranger)?;
    scratch.refused(&check, "test")?;
    scratch.ok(&["source", "change-key", "test", "--key", &other, "--yes"])?;
    scratch.ok(&check)?;
    scratch.ok(&["plugin", "update", "thing", "--yes"])?;
    runs("0.5.0")?;

    // Nothing signed with a revoked key is accepted. What is installed stays.
    scratch.ok(&["source", "revoke-key", &other, "--yes"])?;
    scratch.refused(&check, "revoked")?;
    let update = scratch.build(&Package::new("thing", "0.6.0", &["bops"]))?;
    sign(&update, &stranger)?;
    scratch.refused(
        &["plugin", "install", &update, "--yes", "--trust-key", &other],
        "revoked",
    )?;
    let shown = scratch.ok(&["plugin", "show", "thing"])?;
    assert!(shown.contains("signed by a revoked key"), "{shown}");
    runs("0.5.0")
}
