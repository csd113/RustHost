//! Changes after activation are different from damage found while loading.

use std::{
    fs,
    path::{Path, PathBuf},
    time::{Duration, Instant},
};

use super::{
    install_all, install_over,
    support::{Field as _, Instance, Package, RETRY, Scratch, TestResult},
};

fn executable(scratch: &Scratch, id: &str) -> PathBuf {
    PathBuf::from(scratch.path(&format!(
        "data/plugins/{id}/package/bin/test-plugin{}",
        std::env::consts::EXE_SUFFIX
    )))
}

/// The Unix substitute is a harmless sentinel. It records entry and whether
/// anything was sent, without retaining a single byte from the greeting.
fn substitute(path: &Path) -> TestResult {
    fs::rename(path, path.with_extension("original"))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        fs::write(
            path,
            "#!/bin/sh\necho started > substitute\ndd bs=1 count=1 2>/dev/null | wc -c >> substitute\n",
        )?;
        fs::set_permissions(path, fs::Permissions::from_mode(0o700))?;
    }
    #[cfg(windows)]
    fs::write(path, b"changed executable")?;
    Ok(())
}

#[test]
fn a_changed_program_never_receives_a_greeting() -> TestResult {
    let scratch = Scratch::new("")?;
    let id = "trace-demand";
    let package = scratch.build(&Package::new(id, "0.1.0", &["bops"]))?;
    let _instance = Instance::start(&scratch)?;
    scratch.ok(&install_all(&[&package]))?;
    scratch.ok(&["plugin", "settings", id, "--set", "greeting=kept"])?;
    let program = executable(&scratch, id);
    let state = "data/plugins/trace-demand/state";
    let starts = format!("{state}/starts");
    let call = ["plugin", "call", "trace-demand.bops"];
    let before = scratch.read(&starts)?;
    let record = "data/plugins/trace-demand/install.toml";
    let approved = scratch.read(record)?;
    scratch.write(record, "damaged")?;
    scratch.refused(&call, "install.toml")?;
    assert_eq!(scratch.read(&starts)?, before);
    scratch.write(record, &approved)?;
    substitute(&program)?;
    let outcome = scratch.refused(&call, "changed since activation");
    assert!(!Path::new(&scratch.path(&format!("{state}/substitute"))).exists());
    outcome?;
    let shown = scratch.json(&["plugin", "show", id])?;
    assert_eq!(shown.text("/data/plugin/state"), "unusable");
    assert_eq!(scratch.read(&starts)?, before);
    fs::remove_file(&program)?;
    fs::rename(program.with_extension("original"), &program)?;
    // A request cannot read a changed helper or manifest, either.
    let manifest = scratch.path("data/plugins/trace-demand/package/plugin.toml");
    let original = fs::read(&manifest)?;
    fs::write(&manifest, b"changed")?;
    scratch.refused(&call, "changed since activation")?;
    assert_eq!(scratch.read(&starts)?, before);
    fs::write(&manifest, original)?;
    scratch.ok(&["plugin", "restart", id])?;
    let restarted = scratch.json(&["plugin", "show", id])?;
    assert!(
        restarted
            .text("/data/last_failure")
            .contains("changed since activation")
    );
    scratch.write("data/plugins/trace-demand/package/.DS_Store", "metadata")?;
    let answer = scratch.json(&call)?;
    assert_eq!(answer.text("/data/result/greeting"), "kept");
    assert_eq!(scratch.read(&starts)?.lines().count(), 2);
    Ok(())
}

/// The substitution is made while the service is alive. Its crash is the
/// synchronization point for a retry without a second activation.
#[cfg(unix)]
#[test]
fn a_service_retry_rechecks_the_package() -> TestResult {
    let scratch = Scratch::new("")?;
    let id = "trace-service";
    let package =
        scratch.build(&Package::new(id, "0.1.0", &["watch", "bops", "crash"]).persistent())?;
    let instance = Instance::start(&scratch)?;
    scratch.ok(&install_all(&[&package]))?;
    let show = ["plugin", "show", id];
    let ready = |shown: &serde_json::Value| shown.text("/data/status/data/page") == "a page";
    scratch.wait_for(&show, ready)?;
    let program = executable(&scratch, id);
    let starts = "data/plugins/trace-service/state/starts";
    let before = scratch.read(starts)?;
    substitute(&program)?;
    scratch.refused(
        &["plugin", "call", "trace-service.crash"],
        "[plugin-crashed]",
    )?;
    // The view reads the message and retry count separately. Wait for both.
    let shown = scratch.wait_for(&show, |shown| {
        shown.text("/data/restarts") == "2"
            && shown
                .text("/data/plugin/message")
                .contains("changed since activation")
    })?;
    assert_eq!(shown.text("/data/plugin/state"), "backing-off");
    assert!(!Path::new(&scratch.path("data/plugins/trace-service/state/substitute")).exists());
    assert_eq!(scratch.read(starts)?, before);
    assert_eq!(instance.get("/")?, "a page");
    fs::remove_file(&program)?;
    fs::rename(program.with_extension("original"), &program)?;
    scratch.ok(&["plugin", "restart", id])?;
    scratch.wait_for(&show, ready)?;
    scratch.ok(&["plugin", "call", "trace-service.bops"])?;
    Ok(())
}

/// An update must drain an in-flight start and retire the exact generation
/// before swapping packages or giving the slot to a new call.
#[test]
fn an_update_waits_for_its_in_flight_launch() -> TestResult {
    let scratch = Scratch::new("")?;
    let id = "trace-update";
    let first = scratch.build(&Package::new(id, "0.1.0", &["bops"]))?;
    let second = scratch.build(&Package::new(id, "0.2.0", &["bops"]))?;
    let _instance = Instance::start(&scratch)?;
    scratch.ok(&install_all(&[&first]))?;
    let starts = "data/plugins/trace-update/state/starts";
    let hold = scratch.write("data/plugins/trace-update/state/hold-start", "")?;
    let show = ["plugin", "show", id];
    let call = ["plugin", "call", "trace-update.bops", "--json"];
    let running = scratch.spawn(&call)?;
    scratch.wait_for(&show, |_| {
        scratch.read(starts).is_ok_and(|s| s.lines().count() == 2)
    })?;
    let update = scratch.spawn(&install_over(&second))?;
    scratch.wait_for(&show, |shown| {
        shown.text("/data/plugin/state") == "stopping"
    })?;
    assert_eq!(scratch.read(starts)?, "0.1.0\n0.1.0\n");
    fs::remove_file(hold)?;
    let output = running.wait_with_output()?;
    assert!(output.status.success());
    let answer: serde_json::Value = serde_json::from_slice(&output.stdout)?;
    assert_eq!(answer.text("/data/result/version"), "0.1.0");
    assert!(update.wait_with_output()?.status.success());
    assert_eq!(
        scratch
            .json(&["plugin", "call", "trace-update.bops"])?
            .text("/data/result/version"),
        "0.2.0"
    );
    assert_eq!(scratch.read(starts)?, "0.1.0\n0.1.0\n0.2.0\n0.2.0\n");
    Ok(())
}

/// A startup cancelled before Ready must reap helpers too. A file lock
/// proves liveness without sending any signals from the test.
#[test]
fn cancelling_a_launch_ends_the_entire_tree() -> TestResult {
    let scratch = Scratch::new("")?;
    let package = scratch.build(&Package::new("trace-cancel", "0.1.0", &["work"]))?;
    let _instance = Instance::start(&scratch)?;
    scratch.ok(&install_all(&[&package]))?;
    let hold = scratch.write("data/plugins/trace-cancel/state/hold-start", "")?;
    let ready = scratch.path("data/plugins/trace-cancel/state/worker-ready");
    let call = [
        "plugin",
        "call",
        "trace-cancel.work",
        "--args",
        "{\"count\":1}",
    ];
    let running = scratch.spawn(&call)?;
    let jobs = scratch.wait_for(&["job", "list"], |jobs| {
        Path::new(&ready).exists()
            && jobs
                .list("/data")
                .iter()
                .any(|job| job.text("/state") == "running")
    })?;
    let worker = fs::File::options()
        .read(true)
        .write(true)
        .open(scratch.path("data/plugins/trace-cancel/state/worker-lock"))?;
    assert!(matches!(
        worker.try_lock(),
        Err(fs::TryLockError::WouldBlock)
    ));
    let id = jobs.text("/data/0/id");
    scratch.ok(&["job", "cancel", &id])?;
    let output = running.wait_with_output()?;
    assert!(String::from_utf8_lossy(&output.stderr).contains("[cancelled]"));
    let start = Instant::now();
    let ended = loop {
        match worker.try_lock() {
            Ok(()) => break true,
            Err(fs::TryLockError::WouldBlock) if start.elapsed() < Duration::from_secs(2) => {
                std::thread::sleep(RETRY);
            }
            Err(fs::TryLockError::WouldBlock) => break false,
            Err(fs::TryLockError::Error(error)) => return Err(error.into()),
        }
    };
    fs::remove_file(hold)?;
    assert!(ended, "a child of the cancelled launch is still running");
    scratch.ok(&call)?;
    Ok(())
}

/// A replacement during the probe must not overwrite a restored record
/// or make the uncommitted version current.
#[test]
fn an_update_rechecks_its_record_after_the_probe() -> TestResult {
    let scratch = Scratch::new("")?;
    let id = "trace-commit";
    let first = scratch.build(&Package::new(id, "0.1.0", &["bops"]))?;
    let second = scratch.build(&Package::new(id, "0.2.0", &["bops"]))?;
    let _instance = Instance::start(&scratch)?;
    scratch.ok(&install_all(&[&first]))?;
    let path = "data/plugins/trace-commit/install.toml";
    let record = scratch.read(path)?;
    let hold = scratch.write("data/plugins/trace-commit/state/hold-start", "")?;
    let update = scratch.spawn(&install_over(&second))?;
    scratch.wait_for(&["job", "list"], |_| {
        scratch
            .read("data/plugins/trace-commit/state/starts")
            .is_ok_and(|s| s.ends_with("0.2.0\n"))
    })?;
    scratch.write(path, "damaged")?;
    fs::remove_file(&hold)?;
    let outcome = update.wait_with_output()?;
    assert!(!outcome.status.success());
    assert!(super::support::printed(&outcome).contains("install.toml"));
    assert_eq!(scratch.read(path)?, "damaged");
    let call = ["plugin", "call", "trace-commit.bops"];
    scratch.refused(&call, "install.toml")?;
    // Releasing the candidate changed its copy only. The original marker
    // and launch log must be back before we release the restored version.
    assert_eq!(
        scratch.read("data/plugins/trace-commit/state/starts")?,
        "0.1.0\n"
    );
    fs::remove_file(hold)?;
    scratch.write(path, &record)?;
    scratch.ok(&["plugin", "restart", id])?;
    assert_eq!(scratch.json(&call)?.text("/data/result/version"), "0.1.0");
    Ok(())
}

/// The name alone no longer belongs to us when its directory is replaced.
#[cfg(unix)]
#[test]
fn a_replaced_launch_folder_is_not_executed_or_removed() -> TestResult {
    use std::os::unix::fs::PermissionsExt as _;

    let scratch = Scratch::new("")?;
    let package = scratch.build(&Package::new("trace-path", "0.1.0", &["bops"]))?;
    let _instance = Instance::start(&scratch)?;
    scratch.ok(&install_all(&[&package]))?;
    let folder = fs::read_dir(scratch.path("data/runtime/plugins/run"))?
        .next()
        .ok_or("no launch image")??
        .path();
    let original = folder.with_file_name("original-image");
    fs::set_permissions(&folder, fs::Permissions::from_mode(0o700))?;
    fs::rename(&folder, &original)?;
    fs::create_dir(&folder)?;
    let sentinel = folder.join("unrelated");
    fs::write(&sentinel, b"keep")?;
    std::os::unix::fs::symlink(Path::new(&original).join("package"), folder.join("package"))?;
    scratch.refused(
        &["plugin", "call", "trace-path.bops"],
        "changed since activation",
    )?;
    scratch.ok(&["plugin", "restart", "trace-path"])?;
    scratch.ok(&["plugin", "call", "trace-path.bops"])?;
    assert!(sentinel.is_file(), "a different launch folder was deleted");
    assert_eq!(fs::read(sentinel)?, b"keep");
    Ok(())
}
