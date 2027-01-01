//! Plugins end to end: packages are built, signed, installed and run through
//! the real command line, with and without a running instance.
//!
//! Keys, packages, sites and folders are made for each test and removed again.

mod admin;
mod apps;
#[cfg(unix)]
mod console;
mod launch;
mod support;
mod tor;

use std::{
    path::Path,
    time::{Duration, Instant},
};

use rusthost_package::container::sums::sha256;
use serde_json::Value;

use rusthost::management::{Consent, Request};
use support::{
    Field as _, Instance, Key, Operator, Package, Scratch, TestResult, catalogue_host, copy_folder,
    names, sign,
};

const UNSIGNED: [&str; 2] = ["--yes", "--trust-unverified"];

/// What a source answers whose catalogue was signed with another key.
const WRONG_KEY: &str = "test: the catalogue is signed with another key";

/// The active version of `thing` works and still has the operator's setting.
fn runs(scratch: &Scratch, version: &str) -> TestResult {
    let answer = scratch.json(&["plugin", "call", "thing.bops"])?;
    assert_eq!(answer.text("/data/result/version"), version);
    assert_eq!(answer.text("/data/result/greeting"), "good day");
    Ok(())
}

fn install_all<'a>(files: &[&'a str]) -> Vec<&'a str> {
    [&["plugin", "install"], files, &UNSIGNED].concat()
}

/// Another unsigned package has no claim to the settings and state that exist.
fn install_over(file: &str) -> Vec<&str> {
    [&install_all(&[file])[..], &["--reuse-data"]].concat()
}

/// Detects a check of a refusal that passes because the command itself contains
/// the reason, or because the command failed for another one.
#[test]
fn a_refusal_counts_only_for_its_own_reason() -> TestResult {
    let scratch = Scratch::new("")?;
    let set = ["plugin", "settings", "thing", "--set", "greeting="];
    let call = ["plugin", "call", "thing.bops"];
    assert!(scratch.refused(&set, "greeting").is_err());
    assert!(scratch.refused(&set, "[settings-invalid]").is_err());
    assert!(scratch.refused(&call, "[unknown-operation]").is_err());
    assert!(scratch.refused(&["plugin", "list"], "No plugins").is_err());
    scratch.refused(&set, "[not-installed]")?;
    scratch.refused(&call, "[not-installed]")?;
    Ok(())
}

/// Detects a damaged signature that is shown like a missing one.
#[test]
fn a_damaged_signature_is_not_shown_as_none() -> TestResult {
    let scratch = Scratch::new("")?;
    let file = scratch.build(&Package::new("thing", "0.1.0", &["bops"]))?;
    let signature = |package: &str| -> TestResult<String> {
        let shown = scratch.json(&["package", "inspect", package])?;
        Ok(shown.text("/signature"))
    };
    assert_eq!(signature(&file)?, "none");
    scratch.ok(&install_all(&[&file]))?;
    let copy = scratch.path("copy");
    copy_folder(
        Path::new(&scratch.path("data/plugins/thing/package")),
        Path::new(&copy),
    )?;
    scratch.write("copy/package.sums.minisig", "not a signature")?;
    assert!(signature(&copy)?.contains("cannot be read"));
    Ok(())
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
    let unsigned = "add --trust-unverified if you accept them";
    scratch.refused(&["plugin", "install", file], unsigned)?;
    scratch.refused(&["plugin", "install", file, "--yes"], unsigned)?;
    scratch.refused(&["plugin", "call", "thing.bops"], "[not-installed]")?;
    scratch.ok(&["plugin", "install", file, "--yes", "--trust-unverified"])?;

    let answer = scratch.json(&["plugin", "call", "thing.bops", "--args", "{\"count\":3}"])?;
    assert_eq!(answer.text("/data/result/bops"), "3");
    assert_eq!(answer.text("/data/result/greeting"), "hello");
    let bops = ["plugin", "call", "thing.bops"];
    scratch.refused(&["plugin", "call", "thing.secret"], "[unknown-operation]")?;
    scratch.refused(
        &[&bops[..], &["--args", "{\"count\":-1}"]].concat(),
        "count must be at least 0 [invalid-arguments]",
    )?;
    scratch.refused(
        &[&bops[..], &["--args", "{\"size\":1}"]].concat(),
        "size is not known [invalid-arguments]",
    )?;
    scratch.refused(
        &["plugin", "call", "thing.wrong"],
        "does not match its schema: odd is not known [internal]",
    )?;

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
    scratch.refused(&copy, "max_job_output = 5 B [limit-exceeded]")?;
    assert!(!std::path::Path::new(&out).join("copy.txt").exists());

    // Settings are checked, used and kept without the plugin.
    let settings = ["plugin", "settings", "thing", "--set"];
    scratch.refused(
        &[&settings[..], &["greeting="]].concat(),
        "greeting must have at least 1 characters [settings-invalid]",
    )?;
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

/// The review must catch new requirements before stopping the old worker.
/// A damaged installation must still allow a rejected override to be removed.
#[test]
fn an_update_can_be_configured_before_it_is_enabled() -> TestResult {
    let scratch = Scratch::new("")?;
    let initial = scratch.build(&Package::new("thing", "0.1.0", &["bops"]))?;
    scratch.ok(&install_all(&[&initial]))?;
    let settings = ["plugin", "settings", "thing"];
    scratch.ok(&[
        &settings[..],
        &["--set", "greeting=too long", "--set", "pace=3"],
    ]
    .concat())?;
    scratch.build(&Package::new("thing", "0.1.1", &["bops"]).longest_greeting(5))?;
    let schema = "source/schemas/settings.json";
    scratch.write(
        schema,
        &scratch.read(schema)?.replace(
            r#""properties":{"greeting""#,
            r#""required":["region"],"properties":{"region":{"type":"string"},"greeting""#,
        ),
    )?;
    let update = scratch.build_manifest(&scratch.path("source/plugin.toml"), &support::target())?;
    let install = install_over(&update);
    let review = scratch.refused(&install, "region needs a value. Disable thing")?;
    assert!(review.contains("greeting"), "{review}");
    scratch.ok(&["plugin", "call", "thing.bops"])?;

    scratch.write("data/plugins/thing/package/README.md", "damaged")?;
    scratch.ok(&[&settings[..], &["--reset", "greeting"]].concat())?;
    assert!(
        scratch
            .read("data/plugins/thing/settings.toml")?
            .contains("pace = 3")
    );
    scratch.ok(&["plugin", "disable", "thing"])?;
    scratch.ok(&install)?;
    scratch.refused(&["plugin", "enable", "thing"], "region")?;
    scratch.ok(&[&settings[..], &["--set", "region=local"]].concat())?;
    scratch.ok(&["plugin", "enable", "thing"])?;
    scratch.ok(&["plugin", "call", "thing.bops"])?;
    Ok(())
}

/// A package setting can have the same name as a host control. Editing it
/// must preserve the independent limit and validate the effective combination.
#[test]
fn editing_a_package_setting_preserves_the_host_limit() -> TestResult {
    let scratch = Scratch::new("")?;
    scratch.build(&Package::new("thing", "0.1.0", &["bops"]))?;
    scratch.write(
        "source/schemas/settings.json",
        r#"{
        "type":"object", "additionalProperties":false,
        "properties":{"limits.worker_threads":{"type":"number","enum":[2,3]}},
        "enum":[{},{"limits.worker_threads":2}]
    }"#,
    )?;
    let file = scratch.build_manifest(&scratch.path("source/plugin.toml"), &support::target())?;
    scratch.ok(&install_all(&[&file]))?;
    let args = [
        "plugin",
        "settings",
        "thing",
        "--set",
        "limits.worker_threads=1",
        "--set",
        "settings.limits.worker_threads=2",
    ];
    scratch.ok(&args)?;
    let path = "data/plugins/thing/settings.toml";
    let saved = scratch.read(path)?;
    let table: toml::Table = saved.parse()?;
    let number = |section: &str, key: &str| table.get(section)?.get(key)?.as_integer();
    assert_eq!(number("limits", "worker_threads"), Some(1));
    assert_eq!(number("settings", "limits.worker_threads"), Some(2));
    scratch.refused(
        &[
            "plugin",
            "settings",
            "thing",
            "--set",
            "settings.limits.worker_threads=3",
        ],
        "combination of settings",
    )?;
    assert_eq!(scratch.read(path)?, saved);
    Ok(())
}

/// Detects calls between plugins that wait for a slot their own caller holds,
/// go around a limit or an approval, a file that its owner cannot change after
/// passing it on, and dependencies that are ignored.
#[test]
fn plugins_use_each_other_within_shared_limits() -> TestResult {
    let scratch = Scratch::new("[plugins]\nmax_active_jobs = 1\nmax_call_depth = 1\n")?;
    let last = scratch.build(&Package::new("last", "0.1.0", &["bops", "copy"]))?;
    let middle = Package::new("middle", "0.1.0", &["relay", "convert", "revise"]);
    let middle = scratch.build(&middle.needs("last", &["copy", "bops"]))?;
    let first = Package::new("first", "0.1.0", &["relay"]).needs("middle", &["relay"]);
    let first = scratch.build(&first)?;

    scratch.refused(
        &install_all(&[&middle]),
        "middle needs last ^0.1; it is not installed",
    )?;
    // The order of the files does not matter.
    scratch.ok(&install_all(&[&first, &middle, &last]))?;

    let incomplete = scratch.build(&Package::new("last", "0.1.1", &["bops"]))?;
    scratch.refused(
        &install_over(&incomplete),
        "middle 0.1.0 needs last ^0.1 with last.copy",
    )?;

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
    // What a plugin passes on stays its own.
    let revised = scratch.path("revised");
    let mut revise = convert;
    let [_, _, operation, _, _, _, out] = &mut revise;
    (*operation, *out) = ("middle.revise", &revised);
    scratch.ok(&revise)?;
    assert_eq!(scratch.read("revised/copy.txt")?, "DRAFT; draft, revised");
    assert_eq!(names(&scratch.path("data/runtime/jobs"))?, [""; 0]);
    scratch.refused(
        &["plugin", "call", "first.relay"],
        "max_call_depth = 1 is reached [limit-exceeded]",
    )?;

    // A new version that needs its own user would close a circle.
    let circle = Package::new("last", "0.1.1", &["bops", "copy"]).needs("first", &["relay"]);
    let circle = scratch.build(&circle)?;
    scratch.refused(
        &install_all(&[&circle]),
        "may not depend on each other: first → middle → last → first [dependency]",
    )?;

    scratch.refused(&["plugin", "disable", "last"], "Add --yes to confirm.")?;
    scratch.ok(&["plugin", "disable", "last", "--yes"])?;
    scratch.refused(
        &convert,
        "middle needs last ^0.1, which is disabled [unavailable]",
    )?;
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
    assert!(
        shown
            .pointer("/data/plugin/last_restart")
            .is_some_and(Value::is_i64)
    );
    assert_ne!(shown.text("/data/last_failure"), "");
    scratch.ok(&["plugin", "restart", "watcher"])?;
    assert_eq!(
        scratch.json(&show)?.text("/data/last_failure"),
        shown.text("/data/last_failure")
    );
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
    scratch.refused(
        &["--headless"],
        "RustHost is already running with the data directory",
    )?;
    instance.stop()?;
    assert!(!scratch.is_answering(&instance));

    // A restart brings back what was enabled.
    let instance = Instance::start(&scratch)?;
    page("the start page")?;
    drop(instance);
    Ok(())
}

/// Detects a limit of the operator that does not reach a plugin with several
/// threads, or that lets more jobs start or wait than it allows.
#[test]
fn an_operator_limits_threads_and_jobs() -> TestResult {
    let scratch = Scratch::new("[plugins]\nmax_queued_jobs = 1\n")?;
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
        if expected == (1, 1) {
            let full = "[plugins] max_queued_jobs = 1 is reached; try again later [queue-full]";
            scratch.refused(&work, full)?;
        }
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

/// Detects an update that forgets the last working version, keeps one that never
/// worked or a third one, or touches the operator's data.
#[test]
fn an_update_keeps_one_working_version() -> TestResult {
    let scratch = Scratch::new("")?;
    let folder = |name: &str| scratch.path(&format!("data/plugins/thing/{name}"));
    let package = |version: &str, operations: &[&str]| {
        scratch.build(&Package::new("thing", version, operations))
    };
    // Both packages are checked in full, and nothing else is left behind.
    let keeps = |active: &str, previous: Option<&str>| -> TestResult {
        runs(&scratch, active)?;
        let mut expected = vec!["install.toml", "package"];
        for (name, version) in [("package", Some(active)), ("package.previous", previous)] {
            let Some(version) = version else { continue };
            let kept = scratch.json(&["package", "inspect", &folder(name)])?;
            let built = scratch.json(&["package", "inspect", &package(version, &["bops"])?])?;
            assert_eq!(kept.text("/version"), version);
            assert_eq!(kept.text("/digest"), built.text("/digest"));
        }
        expected.extend(previous.map(|_| "package.previous"));
        expected.extend(["settings.toml", "state"]);
        let mut found = names(&folder(""))?;
        found.retain(|name| !name.starts_with('.'));
        assert_eq!(found, expected);
        assert_eq!(
            names(&scratch.path("data/runtime/plugins/staging"))?,
            [""; 0]
        );
        assert_eq!(scratch.read("data/plugins/thing/state/identity")?, "mine");
        Ok(())
    };
    let install = |file: &str| scratch.ok(&install_over(file));

    let broken = scratch.build(&Package::new("fresh", "0.1.0", &["nonsense"]))?;
    let refused = || {
        scratch.refused(
            &install_over(&broken),
            "the plugin ended before it was ready",
        )
    };
    refused()?;
    assert!(!Path::new(&scratch.path("data/plugins/fresh")).exists());
    let note = "data/plugins/fresh/notes";
    scratch.write(note, "only copy")?;
    refused()?;
    assert_eq!(scratch.read(note)?, "only copy");

    // The first failed launch left data but no record. A failed retry
    // must not append its own launch to the retained state.
    let trace = scratch.build(&Package::new("trace-failed", "0.1.0", &["nonsense"]))?;
    for _ in 0..2 {
        scratch.refused(
            &install_over(&trace),
            "the plugin ended before it was ready",
        )?;
        assert_eq!(
            scratch.read("data/plugins/trace-failed/state/starts")?,
            "0.1.0\n"
        );
    }

    install(&package("0.1.0", &["bops"])?)?;
    scratch.ok(&["plugin", "settings", "thing", "--set", "greeting=good day"])?;
    scratch.write("data/plugins/thing/state/identity", "mine")?;
    keeps("0.1.0", None)?;
    install(&package("0.2.0", &["bops"])?)?;
    keeps("0.2.0", Some("0.1.0"))?;
    let broken = package("0.3.0", &["bops", "nonsense"])?;
    scratch.refused(
        &install_over(&broken),
        "the plugin ended before it was ready",
    )?;
    keeps("0.2.0", Some("0.1.0"))?;
    let newest = package("0.4.0", &["bops"])?;
    install(&newest)?;
    keeps("0.4.0", Some("0.2.0"))?;

    // RustHost ended while the new version was tried, and right after it worked.
    std::fs::rename(folder("package.previous"), folder("package.older"))?;
    std::fs::rename(folder("package"), folder("package.previous"))?;
    scratch.write("data/plugins/thing/package/plugin.toml", "unfinished")?;
    keeps("0.4.0", Some("0.2.0"))?;
    scratch.write("data/plugins/thing/package.older/plugin.toml", "old")?;
    keeps("0.4.0", Some("0.2.0"))?;

    // Damaged files are neither used nor kept, and are no reason to go back.
    scratch.write("data/plugins/thing/package/README.md", "changed")?;
    scratch.refused(&["plugin", "call", "thing.bops"], "[package-invalid]")?;
    install(&newest)?;
    keeps("0.4.0", Some("0.2.0"))?;

    // Changing build metadata alone never requires downgrade consent.
    install(&package("0.4.0+local", &["bops"])?)?;
    install(&newest)?;
    runs(&scratch, "0.4.0")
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
    let check = ["plugin", "check-updates", "--source", "test"];
    let other = stranger.public.clone();
    scratch.ok(&[&add[..], &[&other]].concat())?;
    scratch.refused(&check, WRONG_KEY)?;
    scratch.ok(&["source", "remove", "test"])?;
    scratch.ok(&[&add[..], &[&publisher]].concat())?;
    scratch.ok(&check)?;

    let update = ["plugin", "update", "--yes"];
    scratch.ok(&["plugin", "install", "thing", "--yes"])?;
    scratch.ok(&["plugin", "settings", "thing", "--set", "greeting=good day"])?;
    runs(&scratch, "0.1.0")?;

    // Looking for updates installs nothing.
    let second = release("0.2.0", &["bops", "crash"], 2)?;
    scratch.ok(&check)?;
    runs(&scratch, "0.1.0")?;
    scratch.ok(&update)?;
    runs(&scratch, "0.2.0")?;

    // A version that does not start is undone.
    let broken = release("0.3.0", &["bops", "nonsense"], 3)?;
    scratch.ok(&check)?;
    scratch.refused(
        &update,
        "thing 0.3.0 failed: the plugin ended before it was ready",
    )?;
    runs(&scratch, "0.2.0")?;

    // Content that is not what the publisher listed.
    let mut bytes = std::fs::read(&broken)?;
    let end = bytes.last_mut().ok_or("the package is empty")?;
    *end = end.wrapping_add(1);
    std::fs::write(&broken, &bytes)?;
    scratch.refused(
        &update,
        "the download of thing does not match its catalogue",
    )?;
    // Later catalogue checks need the original, structurally valid archive.
    let end = bytes.last_mut().ok_or("the package is empty")?;
    *end = end.wrapping_sub(1);
    std::fs::write(&broken, bytes)?;

    // Another publisher cannot take the plugin over, signed or not.
    let foreign = scratch.build(&Package::new("thing", "0.4.0", &["bops"]))?;
    let install = ["plugin", "install", &foreign, "--yes", "--trust-unverified"];
    let other_publisher = "RustHost won’t replace thing with a package from another publisher";
    scratch.refused(&install, other_publisher)?;
    sign(&foreign, &stranger)?;
    let signed = [&install[..], &["--trust-key", &other]].concat();
    scratch.refused(&signed, other_publisher)?;

    // An old catalogue is not accepted again.
    host.publish_again(2, &key)?;
    scratch.refused(&check, "test: the catalogue has serial 2, older than 3")?;
    runs(&scratch, "0.2.0")?;

    // What a plugin needs is shown first, and then comes from the same source.
    let user = Package::new("user", "0.1.0", &["relay"]).needs("helper", &["bops"]);
    host.publish(&scratch.build(&user)?, 4, &key)?;
    let helper = Package::new("helper", "0.1.0", &["bops"]);
    host.publish(&scratch.build(&helper)?, 5, &key)?;
    scratch.ok(&check)?;
    let shown = scratch.refused(&["plugin", "install", "user"], "Add --yes to confirm.")?;
    assert!(
        shown.contains("helper ^0.1 for user (required): will be installed"),
        "{shown}"
    );
    scratch.refused(&["plugin", "call", "helper.bops"], "[not-installed]")?;
    scratch.ok(&["plugin", "install", "user", "--yes"])?;
    scratch.ok(&["plugin", "call", "user.relay"])?;

    // Only older versions are left. An update never goes back to one.
    std::fs::remove_file(second)?;
    std::fs::remove_file(broken)?;
    host.publish_again(6, &key)?;
    scratch.ok(&check)?;
    scratch.ok(&update)?;
    let back = ["plugin", "install", "thing@0.1.0", "--yes"];
    scratch.refused(&back, "add --downgrade")?;
    runs(&scratch, "0.2.0")?;
    scratch.ok(&[&back[..], &["--downgrade"]].concat())?;
    runs(&scratch, "0.1.0")
}

/// Detects a new key of a publisher that counts before the operator says so, after
/// a refusal or for another key than the one that was shown, and a revoked key that
/// still counts, also for an installation that was prepared before.
#[test]
fn only_the_operator_changes_a_publishers_key() -> TestResult {
    let host = catalogue_host()?;
    let scratch = Scratch::new("")?.trusting(&host);
    let (key, successor) = (scratch.key("old.key")?, scratch.key("new.key")?);
    let (url, other) = (host.url(), successor.public.clone());
    let old = scratch.build(&Package::new("thing", "0.1.0", &["bops"]))?;
    let old = host.publish(&old, 1, &key)?;
    let add = ["source", "add", &url, "--name", "test", "--yes", "--key"];
    let check = ["plugin", "check-updates", "--source", "test"];
    scratch.ok(&[&add[..], &[&key.public]].concat())?;
    scratch.ok(&check)?;
    scratch.ok(&["plugin", "install", "thing", "--yes"])?;
    scratch.ok(&["plugin", "settings", "thing", "--set", "greeting=good day"])?;

    // Packages under the old key leave the catalogue.
    std::fs::remove_file(old)?;
    let moved = scratch.build(&Package::new("thing", "0.5.0", &["bops"]))?;
    host.publish(&moved, 2, &successor)?;
    scratch.refused(&check, WRONG_KEY)?;
    let change = ["source", "change-key", "test", "--key", &other];
    let shown = scratch.refused(&change, "Add --yes to confirm.")?;
    assert!(shown.contains(&key.public), "{shown}");
    scratch.refused(&check, WRONG_KEY)?;
    let stranger = scratch.key("stranger.key")?;
    let outdated = Request::ChangeSourceKey {
        name: "test".to_owned(),
        old: stranger.public.parse()?,
        key: other.parse()?,
    };
    let answer = Operator::new(&scratch)?.ask(outdated);
    assert!(answer.is_err_and(|error| {
        error
            .to_string()
            .contains("the key for test changed during review")
    }));
    scratch.refused(&check, WRONG_KEY)?;
    runs(&scratch, "0.1.0")?;
    scratch.ok(&[&change[..], &["--yes"]].concat())?;
    scratch.ok(&check)?;
    scratch.ok(&["plugin", "update", "thing", "--yes"])?;
    runs(&scratch, "0.5.0")?;

    // Nothing signed with a revoked key is accepted. What is installed stays.
    let next = scratch.build(&Package::new("thing", "0.5.1", &["bops"]))?;
    sign(&next, &successor)?;
    let operator = Operator::new(&scratch)?;
    let plan = operator.prepare(&next, &successor)?;
    operator.ask(Request::RevokeKey(other.parse()?))?;
    let answer = operator.commit(&plan);
    assert!(answer.is_err_and(|error| error.to_string().contains("revoked")));
    drop(operator);
    scratch.refused(&check, "test: this source’s signing key has been revoked")?;
    let revoked = scratch.build(&Package::new("thing", "0.6.0", &["bops"]))?;
    sign(&revoked, &successor)?;
    scratch.refused(
        &[
            "plugin",
            "install",
            &revoked,
            "--yes",
            "--trust-key",
            &other,
        ],
        "thing is signed by a revoked key",
    )?;
    let shown = scratch.ok(&["plugin", "show", "thing"])?;
    assert!(shown.contains("signed by a revoked key"), "{shown}");
    runs(&scratch, "0.5.0")
}

/// `thing` 0.1.5 with settings and state, and an older version of its publisher.
struct Downgrade {
    scratch: Scratch,
    key: Key,
    old: String,
    new: String,
}

impl Downgrade {
    fn new() -> TestResult<Self> {
        let scratch = Scratch::new("")?;
        let key = scratch.key("publisher.key")?;
        let mut test = Self {
            scratch,
            key,
            old: String::new(),
            new: String::new(),
        };
        test.old = test.build(&Package::new("thing", "0.1.0", &["bops"]))?;
        test.new = test.build(&Package::new("thing", "0.1.5", &["bops", "crash"]))?;
        test.scratch.ok(&test.install(&test.new))?;
        let set = ["plugin", "settings", "thing", "--set", "greeting=good day"];
        test.scratch.ok(&set)?;
        test.scratch
            .write("data/plugins/thing/state/identity", "mine")?;
        Ok(test)
    }

    fn build(&self, package: &Package) -> TestResult<String> {
        let path = self.scratch.build(package)?;
        sign(&path, &self.key)?;
        Ok(path)
    }

    fn install<'a>(&'a self, file: &'a str) -> Vec<&'a str> {
        let key = &self.key.public;
        vec!["plugin", "install", file, "--yes", "--trust-key", key]
    }

    fn go_back<'a>(&'a self, file: &'a str) -> Vec<&'a str> {
        [&self.install(file)[..], &["--downgrade"]].concat()
    }

    /// One complete version, with the settings and state of the operator.
    fn keeps(&self, version: &str) -> TestResult {
        runs(&self.scratch, version)?;
        let mut found = names(&self.scratch.path("data/plugins/thing"))?;
        found.retain(|name| name.starts_with("state"));
        assert_eq!(found, ["state"]);
        let state = self.scratch.read("data/plugins/thing/state/identity")?;
        assert_eq!(state, "mine");
        Ok(())
    }
}

/// Detects an older version that replaces a newer one, or uses what it left,
/// without an answer to exactly that, or although something cannot work with it.
#[test]
fn only_the_operator_goes_back_to_an_older_version() -> TestResult {
    let test = Downgrade::new()?;
    let (scratch, old) = (&test.scratch, &test.old);

    // The general yes is no answer.
    let shown = scratch.refused(&test.install(old), "add --downgrade")?;
    assert!(shown.contains("DOWNGRADE from 0.1.5"), "{shown}");
    assert!(
        shown.contains("RustHost cannot verify compatibility")
            && shown.contains("back up")
            && shown.contains("before downgrading"),
        "{shown}"
    );
    test.keeps("0.1.5")?;

    // The answer does not cover another publisher, settings or dependencies.
    let stranger = scratch.key("stranger.key")?;
    let foreign = scratch.build(&Package::new("thing", "0.1.1", &["bops"]))?;
    sign(&foreign, &stranger)?;
    let mut words = test.go_back(&foreign);
    words.extend(["--trust-key", &stranger.public]);
    words.drain(4..6);
    scratch.refused(
        &words,
        "RustHost won’t replace thing with a package from another publisher",
    )?;
    let strict = Package::new("thing", "0.1.2", &["bops"]).longest_greeting(5);
    scratch.refused(&test.go_back(&test.build(&strict)?), "[settings-invalid]")?;
    let user = Package::new("user", "0.1.0", &["relay"]).needs("thing", &["crash"]);
    scratch.ok(&test.install(&test.build(&user)?))?;
    scratch.refused(
        &test.go_back(old),
        "user 0.1.0 needs thing ^0.1 with thing.crash, which 0.1.0 does not have",
    )?;
    // Not even together with a version that could: it might not start.
    let easy = test.build(&Package::new("user", "0.0.9", &["bops"]))?;
    let mut both = test.go_back(old);
    both.insert(3, &easy);
    scratch.refused(&both, "user 0.1.0 needs thing ^0.1 with thing.crash")?;
    // A broken caller cannot supply a manifest, but its approved
    // operations still constrain the first step of a batch.
    scratch.write("data/plugins/user/package/README.md", "damaged")?;
    scratch.refused(&both, "user 0.1.0 needs thing ^0.1 with thing.crash")?;
    test.keeps("0.1.5")?;
    scratch.ok(&["plugin", "remove", "user"])?;

    // An answer to one plan does not count after another installation.
    let operator = Operator::new(scratch)?;
    let plan = operator.prepare(old, &test.key)?;
    let other = test.build(&Package::new("thing", "0.1.6", &["bops"]))?;
    let results = operator.commit(&operator.prepare(&other, &test.key)?)?;
    assert!(
        matches!(results.as_slice(), [result] if result.id.as_str() == "thing" && result.error.is_none()),
        "{results:?}"
    );
    let answer = operator.commit(&plan);
    assert!(answer.is_err_and(|error| {
        error
            .to_string()
            .contains("installed plugins changed during review")
    }));
    // Nor if that one was removed again, and left its data.
    operator.remove("thing")?;
    let plan = operator.prepare(old, &test.key)?;
    operator.commit(&operator.prepare(&test.new, &test.key)?)?;
    operator.remove("thing")?;
    let answer = operator.commit(&plan);
    assert!(answer.is_err_and(|error| {
        error
            .to_string()
            .contains("installed plugins changed during review")
    }));
    drop(operator);

    // What a removed version left counts as well, also for another publisher.
    scratch.refused(&test.install(old), "add --downgrade")?;
    let mut words = test.install(&foreign);
    words.splice(4.., ["--trust-key", &stranger.public, "--reuse-data"]);
    scratch.refused(&words, "add --downgrade")?;
    scratch.ok(&test.go_back(old))?;
    test.keeps("0.1.0")
}

/// Detects a downgrade that loses settings or state, that leaves parts of two
/// versions behind if it is cancelled, fails or is interrupted, that can still be
/// confirmed after it was cancelled, or that blocks later updates.
#[test]
fn a_downgrade_keeps_one_working_version() -> TestResult {
    let test = Downgrade::new()?;
    let scratch = &test.scratch;
    let folder = |name: &str| scratch.path(&format!("data/plugins/thing/{name}"));

    let operator = Operator::new(scratch)?;
    let plan = operator.prepare(&test.old, &test.key)?;
    assert!(plan.consents().contains(&Consent::Downgrade));
    operator.cancel(&plan)?;
    let answer = operator.commit(&plan);
    assert!(answer.is_err_and(|error| {
        error
            .to_string()
            .contains("installation review expired. Start a new review")
    }));
    drop(operator);
    test.keeps("0.1.5")?;

    let broken = test.build(&Package::new("thing", "0.1.3", &["bops", "nonsense"]))?;
    scratch.refused(
        &test.go_back(&broken),
        "the plugin ended before it was ready",
    )?;
    test.keeps("0.1.5")?;

    // RustHost ended while the older version was tried on a copy of the state.
    std::fs::rename(folder("package"), folder("package.previous"))?;
    std::fs::rename(folder("state"), folder("state.before"))?;
    scratch.write("data/plugins/thing/package/plugin.toml", "unfinished")?;
    scratch.write("data/plugins/thing/state/identity", "damaged")?;
    test.keeps("0.1.5")?;

    // A directory alone is never authority to replace the live identity.
    std::fs::create_dir(folder("state.repair"))?;
    runs(scratch, "0.1.5")?;
    assert_eq!(scratch.read("data/plugins/thing/state/identity")?, "mine");
    std::fs::remove_dir(folder("state.repair"))?;
    test.keeps("0.1.5")?;

    scratch.ok(&test.go_back(&test.old))?;
    test.keeps("0.1.0")?;
    // Right after it worked: the copy is the state now.
    scratch.write("data/plugins/thing/state.before/identity", "outdated")?;
    test.keeps("0.1.0")?;
    // Even if RustHost could not delete it at once.
    let operator = Operator::new(scratch)?;
    scratch.write("data/plugins/thing/state.before/identity", "outdated")?;
    operator.remove("thing")?;
    drop(operator);
    // An update needs no such answer.
    scratch.ok(&test.install(&test.new))?;
    test.keeps("0.1.5")
}

/// Detects a download that is cut off because its visitor pauses, on the public
/// listener or behind a plugin, and a pause that others have to wait for.
#[test]
fn a_paused_download_is_complete_here_and_behind_a_plugin() -> TestResult {
    let scratch = Scratch::new("")?;
    // Far more than sockets buffer.
    let lines: Vec<String> = (10_000_000..12_200_000)
        .map(|line: u32| line.to_string())
        .collect();
    let content = lines.join("\n");
    scratch.write("data/site/large.txt", &content)?;
    let reader = Package::new("reader", "0.1.0", &["linger"]).persistent();
    let reader = scratch.build(&reader)?;
    let instance = Instance::start(&scratch)?;
    scratch.ok(&install_all(&[&reader]))?;

    let pause = Duration::from_secs(8);
    std::thread::scope(|scope| -> TestResult {
        let download = scope.spawn(|| {
            let body = instance.get_slowly("/large.txt", pause);
            body.map_err(|error| error.to_string())
        });
        std::thread::sleep(pause / 2);
        let start = Instant::now();
        assert_eq!(instance.get("/")?, "a page");
        assert!(start.elapsed() < pause / 4);
        let body = download.join().map_err(|_panic| "the download failed")??;
        assert_eq!(body.len(), content.len());
        assert!(body == content.as_bytes(), "the content was changed");
        Ok(())
    })?;
    let show = ["plugin", "show", "reader"];
    let shown = scratch.wait_for(&show, |shown| {
        !shown.text("/data/status/data/page").is_empty()
    })?;
    assert_eq!(
        shown.text("/data/status/data/page"),
        sha256(content.as_bytes())
    );
    Ok(())
}

/// Detects a status, a reason or a needed restart that only `--json` or a log
/// tells, and reported text that passes as a statement of `RustHost`.
#[test]
fn plain_text_tells_what_a_plugin_reports_and_when_to_restart_it() -> TestResult {
    let scratch = Scratch::new("")?;
    scratch.write("data/site/index.html", "a page\nPublisher:  somebody else")?;
    let watcher = scratch
        .build(&Package::new("watcher", "0.1.0", &["watch", "work", "bops"]).persistent())?;
    let quitter = scratch.build(&Package::new("quitter", "0.1.0", &["quit"]).persistent())?;
    let idle = scratch.build(&Package::new("idle", "0.1.0", &["bops"]))?;
    let _instance = Instance::start(&scratch)?;
    scratch.ok(&install_all(&[&watcher, &quitter, &idle]))?;

    let show = ["plugin", "show", "watcher"];
    let shown = scratch.wait_for_text(&show, "page: a page")?;
    assert!(
        shown.contains(
            "State:      running\nReports:    ready (says the plugin, not checked)\n            \
             all is well Publisher:  the RustHost project (verified)\n            page:"
        ),
        "{shown}"
    );
    assert!(
        shown.contains("            page: a page Publisher:  somebody else\n"),
        "{shown}"
    );

    let listed = scratch.wait_for_text(&["plugin", "list"], "    says: all is well Publisher:")?;
    for text in [&shown, &listed] {
        assert!(!text.contains("\nPublisher:  the RustHost"), "{text}");
        assert!(
            !text
                .lines()
                .any(|line| line.starts_with(' ') && line.trim().is_empty())
        );
    }

    // The values that a running plugin reads only when it starts.
    let set = |id: &str, value: &str| scratch.ok(&["plugin", "settings", id, "--set", value]);
    let restart = "Restart the plugin to apply all changes";
    let threads = |shown: &serde_json::Value| shown.text("/data/status/data/threads");
    let before = threads(&scratch.json(&show)?);
    assert_ne!(before, "3");
    for (id, value, needs_restart) in [
        ("watcher", "pace=2", true),
        ("watcher", "greeting=good day", true),
        ("watcher", "pace=1", false),
        ("watcher", "limits.max_concurrent_jobs=2", false),
        ("watcher", "limits.worker_threads=3", true),
        ("watcher", "limits.worker_threads=3", true),
        ("watcher", "limits.max_concurrent_jobs=1", true),
        ("idle", "limits.worker_threads=3", false),
    ] {
        let printed = set(id, value)?;
        assert_eq!(printed.contains(restart), needs_restart, "{id} {value}");
    }
    for (id, needs_restart) in [("watcher", "true"), ("idle", "false")] {
        let settings = scratch.json(&["plugin", "settings", id])?;
        for key in ["pace", "limits.worker_threads"] {
            let setting = settings.item("/data", "key", key);
            assert_eq!(setting.text("/needs_restart"), needs_restart, "{id} {key}");
        }
    }
    let listed = scratch.ok(&["plugin", "settings", "watcher"])?;
    let threads_listed = listed
        .split("limits.")
        .find(|text| text.starts_with("worker_threads"));
    assert!(
        threads_listed.is_some_and(|text| text.contains("takes effect after a restart")),
        "{listed}"
    );
    // A status report can still show the startup value while new calls
    // already see a different thread budget. Ask the worker itself.
    let work = ["plugin", "call", "watcher.work", "--args", r#"{"count":1}"#];
    let bops = scratch.json(&["plugin", "call", "watcher.bops"])?;
    assert_eq!(bops.text("/data/result/greeting"), "good day");
    assert_eq!(threads(&scratch.json(&show)?), before);
    assert_eq!(scratch.json(&work)?.text("/data/result/count"), before);
    scratch.ok(&["plugin", "restart", "watcher"])?;
    scratch.wait_for(&show, |shown| threads(shown) == "3")?;
    assert_eq!(scratch.json(&work)?.text("/data/result/count"), "3");

    // The reason is shown, but the plugin's own words stay out of the log.
    let reason = "the plugin ended unexpectedly. Plugin report: the service gave up";
    let shown = scratch.wait_for_text(&["plugin", "show", "quitter"], reason)?;
    assert!(
        shown.contains("Reports:    failed (says the plugin, not checked; its last report)\n"),
        "{shown}"
    );
    let log = scratch.read("data/runtime/logs/rusthost.log")?;
    assert!(log.contains("the plugin ended unexpectedly"), "{log}");
    assert!(!log.contains("gave up"), "{log}");
    Ok(())
}

/// Detects an unsigned package that gets the settings and state of another one
/// because it has the same name, and a refusal that changes something.
#[test]
fn an_unsigned_package_has_no_claim_to_what_another_left() -> TestResult {
    let scratch = Scratch::new("")?;
    let known = scratch.build(&Package::new("thing", "0.1.0", &["bops"]))?;
    let known_copy = scratch.path("known.rhp");
    std::fs::copy(&known, &known_copy)?;
    // The same name and version, with other content.
    let other = scratch.build(&Package::new("thing", "0.1.0", &["bops", "crash"]))?;
    let newer = scratch.build(&Package::new("thing", "0.2.0", &["bops"]))?;
    let install = |file: &str| scratch.ok(&install_all(&[file]));
    let kept = || -> TestResult<Vec<String>> {
        [
            "install.toml",
            "settings.toml",
            "secrets.toml",
            "state/identity",
        ]
        .iter()
        .map(|name| scratch.read(&format!("data/plugins/thing/{name}")))
        .collect()
    };
    let refused = |file: &str| -> TestResult {
        let before = (kept()?, names(&scratch.path("data/plugins/thing"))?);
        let printed = scratch.refused(&install_all(&[file]), "add --reuse-data")?;
        assert!(printed.contains("RustHost can’t verify that this unsigned package and the saved data are from the same publisher"), "{printed}");
        assert!(!printed.contains("mine"), "{printed}");
        let after = (kept()?, names(&scratch.path("data/plugins/thing"))?);
        assert_eq!(before, after);
        Ok(())
    };

    install(&known_copy)?;
    scratch.ok(&["plugin", "settings", "thing", "--set", "greeting=good day"])?;
    scratch.write("data/plugins/thing/state/identity", "mine")?;
    scratch.write("data/plugins/thing/secrets.toml", "word = \"mine\"\n")?;

    // While it is installed, and after its removal.
    refused(&other)?;
    refused(&newer)?;
    runs(&scratch, "0.1.0")?;
    scratch.ok(&["plugin", "remove", "thing"])?;
    refused(&other)?;
    refused(&newer)?;
    scratch.refused(&["plugin", "call", "thing.bops"], "[not-installed]")?;

    // The very same package is known.
    install(&known_copy)?;
    runs(&scratch, "0.1.0")?;

    // The operator may decide otherwise, for this package only.
    scratch.ok(&install_over(&newer))?;
    runs(&scratch, "0.2.0")?;
    assert_eq!(scratch.read("data/plugins/thing/state/identity")?, "mine");
    scratch.ok(&["plugin", "remove", "thing"])?;
    refused(&known_copy)
}

/// Catalogue selection and executable-header checks alone let mutually
/// inconsistent, validly signed metadata reach an installation probe.
#[test]
fn signed_compatibility_claims_must_agree_before_launch() -> TestResult {
    let host = catalogue_host()?;
    let scratch = Scratch::new("")?.trusting(&host);
    let key = scratch.key("publisher.key")?;
    let id = "trace-compat";
    let plugin = |version| Package::new(id, version, &["bops"]);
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
    host.publish(&scratch.build(&plugin("0.1.0"))?, 1, &key)?;
    let check = ["plugin", "check-updates", "--source", "test"];
    scratch.ok(&check)?;
    scratch.ok(&["plugin", "install", id, "--yes"])?;
    let starts = "data/plugins/trace-compat/state/starts";
    let record = "data/plugins/trace-compat/install.toml";
    let before = scratch.read(record)?;
    let launched = scratch.read(starts)?;
    assert!(launched.contains("0.1.0"));
    let other = support::target().replacen('-', "-fixture-", 1);
    let builds = [
        (
            "0.2.0",
            scratch.build(&plugin("0.2.0").protocol(2))?,
            vec![1],
        ),
        ("0.3.0", scratch.build(&plugin("0.3.0"))?, vec![1, 2]),
        (
            "0.4.0",
            scratch.build_for(&plugin("0.4.0"), &other)?,
            vec![1],
        ),
    ];
    for (serial, (version, file, protocol)) in (2..).zip(builds) {
        host.publish(&file, serial, &key)?;
        host.advertise(version, &protocol, &key)?;
        scratch.ok(&check)?;
        scratch.refused(
            &["plugin", "update", id, "--yes"],
            "is not what the catalogue",
        )?;
        assert_eq!(scratch.read(record)?, before);
        assert_eq!(scratch.read(starts)?, launched);
    }
    scratch.ok(&["plugin", "call", "trace-compat.bops"])?;
    Ok(())
}

/// The provider can still move from B to C after a separate source
/// withdraws the direct A to C confirmation used by the original caller.
#[test]
fn a_review_cannot_outlive_its_callers_publisher_approval() -> TestResult {
    let scratch = Scratch::new("")?;
    let first = scratch.key("first.key")?;
    let second = scratch.key("second.key")?;
    let third = scratch.key("third.key")?;
    let operator = Operator::new(&scratch)?;
    let prepare = |package: &Package, key: &Key| {
        let file = scratch.build(package)?;
        sign(&file, key)?;
        operator.prepare(&file, key)
    };
    let provider = |version| Package::new("leaf", version, &["bops"]);
    let caller = Package::new("caller", "0.1.0", &["relay"]).needs("leaf", &["bops"]);
    for package in [provider("0.1.0"), caller] {
        let installed = operator.commit(&prepare(&package, &first)?)?;
        assert!(installed.iter().all(|item| item.enabled), "{installed:?}");
    }
    for name in ["chain", "direct"] {
        operator.ask(Request::AddSource {
            name: Some(name.to_owned()),
            location: format!("https://localhost/{name}.json"),
            key: first.public.parse()?,
        })?;
    }
    let change = |name: &str, old: &Key, new: &Key| {
        operator.ask(Request::ChangeSourceKey {
            name: name.to_owned(),
            old: old.public.parse()?,
            key: new.public.parse()?,
        })
    };
    change("chain", &first, &second)?;
    let installed = operator.commit(&prepare(&provider("0.1.1"), &second)?)?;
    assert!(installed.iter().all(|item| item.enabled), "{installed:?}");
    change("chain", &second, &third)?;
    change("direct", &first, &third)?;
    let update = prepare(&provider("0.1.2"), &third)?;
    operator.ask(Request::RemoveSource("direct".to_owned()))?;
    let refusal = operator
        .commit(&update)
        .err()
        .ok_or("accepted the withdrawn grant")?;
    assert!(
        refusal.to_string().contains("no longer approved"),
        "{refusal}"
    );
    drop(operator);
    assert!(
        scratch
            .ok(&["plugin", "call", "caller.relay"])?
            .contains("0.1.1")
    );
    // Only the outer caller is staged. Its installed dependency still
    // requires the A to B approval for leaf.
    let outer = Package::new("outer", "0.1.0", &["relay"]).needs("caller", &["relay"]);
    let file = scratch.build(&outer)?;
    sign(&file, &first)?;
    let operator = Operator::new(&scratch)?;
    let plan = operator.prepare(&file, &first)?;
    operator.ask(Request::RemoveSource("chain".to_owned()))?;
    let refusal = operator
        .commit(&plan)
        .err()
        .ok_or("accepted the withdrawn indirect grant")?;
    assert!(
        refusal.to_string().contains("no longer approved"),
        "{refusal}"
    );
    // A missing transition must not silently disappear from the next
    // preview. It could be restored before commit and withdrawn again.
    let refusal = operator
        .prepare(&file, &first)
        .err()
        .ok_or("reviewed an unapproved indirect publisher change")?;
    assert!(
        refusal.to_string().contains("no longer approved"),
        "{refusal}"
    );
    Ok(())
}

/// Late installation and removal do not change a caller's grant. Use a new
/// engine for each call so a dispatched call must also start a process.
#[test]
fn a_nested_call_keeps_its_approved_recipient() -> TestResult {
    let scratch = Scratch::new("")?;
    let author = scratch.key("author.key")?;
    let stranger = scratch.key("stranger.key")?;
    let helper = "trace-helper";
    let caller = Package::new("caller", "0.1.0", &["relay", "convert"])
        .needs(helper, &["copy", "bops"])
        .optional();
    let signed = |package: &Package, key: &Key| -> TestResult {
        let file = scratch.build(package)?;
        sign(&file, key)?;
        scratch.ok(&[
            "plugin",
            "install",
            &file,
            "--trust-key",
            &key.public,
            "--yes",
            "--reuse-data",
        ])?;
        Ok(())
    };
    signed(&caller, &author)?;
    let relay = ["plugin", "call", "caller.relay"];
    scratch.refused(&relay, "not-installed")?;
    let starts = "data/plugins/trace-helper/state/starts";
    let input = format!(
        "source={}",
        scratch.write("fixture.txt", "in the right hands")?
    );
    let out = scratch.path("out");
    let convert = [
        "plugin",
        "call",
        "caller.convert",
        "--input",
        &input,
        "--out",
        &out,
    ];
    let denied = || -> TestResult {
        let before = scratch.read(starts)?;
        scratch.refused(&relay, "not-approved")?;
        scratch.refused(&convert, "not-approved")?;
        assert_eq!(scratch.read(starts)?, before);
        assert!(!Path::new(&out).join("copy.txt").exists());
        Ok(())
    };
    let receiver = |version| Package::new(helper, version, &["bops", "copy"]);
    signed(&receiver("0.1.0"), &stranger)?;
    denied()?;
    scratch.ok(&["plugin", "remove", helper, "--yes"])?;
    signed(&receiver("0.1.1"), &author)?;
    scratch.ok(&relay)?;
    scratch.ok(&["plugin", "remove", helper, "--yes"])?;
    signed(&receiver("0.1.2"), &stranger)?;
    denied()?;
    // A local installation can use a directly confirmed successor. Merely
    // registering a source or reviewing the change cannot give that approval.
    scratch.ok(&[
        "source",
        "add",
        "https://localhost:1/test.json",
        "--name",
        "test",
        "--key",
        &author.public,
        "--yes",
    ])?;
    let rotate = ["source", "change-key", "test", "--key", &stranger.public];
    scratch.refused(&rotate, "Add --yes to confirm.")?;
    denied()?;
    scratch.ok(&[&rotate[..], &["--yes"]].concat())?;
    scratch.ok(&convert)?;
    assert_eq!(scratch.read("out/copy.txt")?, "IN THE RIGHT HANDS");
    Ok(())
}
