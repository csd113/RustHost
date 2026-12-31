//! Tor hosting by one command. A test plugin has the name of the real one.

use crate::support::{Field as _, Instance, Package, Scratch, TestResult, catalogue_host, names};

const PLUGIN: &str = "rusthost-arti";
const STATUS: [&str; 2] = ["tor", "status"];
const CHECK: [&str; 4] = ["plugin", "check-updates", "--source", "test"];
const CUSTOM: [&str; 5] = ["plugin", "install", PLUGIN, "--source", "test"];
const CONFIRM: [&str; 6] = ["plugin", "install", PLUGIN, "--source", "test", "--yes"];

fn package(version: &str, operation: &str) -> Package {
    Package::new(PLUGIN, version, &[operation]).persistent()
}

/// Detects an installation of Tor hosting from anything but a verified, stable
/// and compatible package, or without a yes; a failure that changes the site,
/// its settings or the version that works; and a status that is not true.
#[test]
fn tor_hosting_comes_from_a_trusted_catalogue_or_not_at_all() -> TestResult {
    let host = catalogue_host()?;
    let scratch = Scratch::new("")?.trusting(&host);
    let (key, stranger) = (scratch.key("publisher.key")?, scratch.key("stranger.key")?);
    let settings = scratch.read("data/settings.toml")?;
    let instance = Instance::start(&scratch)?;
    let folder = scratch.path("data/plugins");
    let add = |name: &str, url: &str, key: &str| {
        scratch.ok(&["source", "add", url, "--name", name, "--yes", "--key", key])
    };

    // Status alone must not attempt installation.
    assert!(scratch.ok(&STATUS)?.contains("Tor hosting: not installed"));

    let later = scratch.build(&package("0.3.0", "watch").protocol(2))?;
    host.publish(&later, 1, &key)?;
    add("test", &host.url(), &stranger.public)?;
    scratch.refused(&CHECK, crate::WRONG_KEY)?;
    scratch.ok(&["source", "remove", "test"])?;
    add("test", &host.url(), &key.public)?;
    scratch.ok(&CHECK)?;
    scratch.refused(&CONFIRM, "no stable version of rusthost-arti is offered")?;

    let first = host.publish(&scratch.build(&package("0.1.0", "watch"))?, 2, &key)?;
    host.publish(&scratch.build(&package("0.2.0-beta.1", "watch"))?, 3, &key)?;
    scratch.ok(&CHECK)?;
    let shown = scratch.refused(&CUSTOM, "Add --yes to confirm.")?;
    assert!(shown.contains("not from the RustHost project"), "{shown}");
    assert!(shown.contains("(rusthost-arti)"), "{shown}");
    let good = std::fs::read(&first)?;
    let mut damaged = good.clone();
    *damaged.last_mut().ok_or("the package is empty")? ^= 1;
    std::fs::write(&first, damaged)?;
    scratch.refused(&CONFIRM, "does not match its catalogue")?;
    std::fs::write(&first, good)?;
    assert_eq!(names(&folder)?, Vec::<String>::new());

    // A catalogue that cannot be read might have offered the same plugin.
    add("silent", "https://localhost:1/catalogue.json", &key.public)?;
    scratch.refused(
        &["plugin", "check-updates", "--source", "silent"],
        "silent: localhost: cannot connect",
    )?;
    scratch.ok(&["source", "remove", "silent"])?;
    assert_eq!(names(&folder)?, Vec::<String>::new());

    scratch.ok(&CONFIRM)?;
    let tor = scratch.wait_for(&STATUS, |tor| tor.text("/data/state") == "running")?;
    assert_eq!(tor.text("/data/version"), "0.1.0");
    assert_eq!(tor.text("/data/enabled"), "true");

    // A later viewer must see that the retained offers are stale, even
    // though the manager can still read the verified catalogue.
    let source = || -> TestResult<serde_json::Value> {
        scratch
            .json(&["source", "list"])?
            .list("/data")
            .into_iter()
            .find(|source| source.text("/name") == "test")
            .ok_or_else(|| "missing test source".into())
    };
    host.publish_again(2, &key)?;
    scratch.refused(&CHECK, "test: the catalogue has serial 2, older than 3")?;
    let stale = source()?;
    assert_eq!(stale.text("/serial"), "3");
    assert_eq!(stale.text("/problem"), "");
    assert!(stale.text("/refresh_error").contains("older than 3"));

    // A version that does not start leaves the working one alone.
    scratch.write("data/plugins/rusthost-arti/state/identity", "mine")?;
    host.publish(&scratch.build(&package("0.4.0", "nonsense"))?, 4, &key)?;
    scratch.ok(&CHECK)?;
    assert_eq!(source()?.text("/refresh_error"), "");
    scratch.refused(&CONFIRM, "rusthost-arti 0.4.0 failed")?;
    let tor = scratch.wait_for(&STATUS, |tor| tor.text("/data/state") == "running")?;
    assert_eq!(tor.text("/data/version"), "0.1.0");

    scratch.ok(&["plugin", "disable", PLUGIN])?;
    assert_eq!(scratch.json(&STATUS)?.text("/data/state"), "disabled");
    let identity = scratch.read("data/plugins/rusthost-arti/state/identity")?;
    assert_eq!(identity, "mine");
    assert_eq!(scratch.read("data/settings.toml")?, settings);
    assert_eq!(instance.get("/")?, "a page");
    Ok(())
}

/// Detects a download that goes on after the operator stopped it, and one that
/// leaves files behind.
#[cfg(unix)]
#[test]
fn a_download_ends_when_the_operator_stops_it() -> TestResult {
    use std::io::{BufRead as _, BufReader, Read as _};

    let host = catalogue_host()?;
    let scratch = Scratch::new("")?.trusting(&host);
    // The signed catalogue points to a server that accepts the request
    // but never answers. Cancel the actual file transfer after staging.
    let silent = std::net::TcpListener::bind("127.0.0.1:0")?;
    host.server().write(
        "data/site/catalogue.toml",
        &format!(
            "url = \"https://localhost:{}/<file>\"\n[publisher]\nname = \"Test publisher\"\n",
            silent.local_addr()?.port()
        ),
    )?;
    let key = scratch.key("publisher.key")?;
    host.publish(&scratch.build(&package("0.1.0", "watch"))?, 1, &key)?;
    scratch.ok(&[
        "source",
        "add",
        &host.url(),
        "--name",
        "test",
        "--yes",
        "--key",
        &key.public,
    ])?;
    scratch.ok(&CHECK)?;
    let instance = Instance::start(&scratch)?;
    let mut command = scratch.spawn(&CONFIRM)?;
    let mut printed = BufReader::new(command.stderr.take().ok_or("no error output")?);
    let mut line = String::new();
    printed.read_line(&mut line)?;
    assert_eq!(line, "Checking packages\n");
    line.clear();
    printed.read_line(&mut line)?;
    assert_eq!(line, "Downloading rusthost-arti 0.1.0\n");
    let (mut download, _) = silent.accept()?;
    let staging = scratch.path("data/runtime/plugins/staging");
    assert_eq!(names(&staging)?.len(), 1);
    let process = command.id().to_string();
    let sent = std::process::Command::new("kill")
        .args(["-INT", &process])
        .status()?;
    assert!(sent.success());
    assert_eq!(command.wait()?.code(), Some(1));
    // The command only asks: RustHost itself has to end the connection. It would
    // give up after 15 seconds anyway.
    download.set_read_timeout(Some(std::time::Duration::from_secs(8)))?;
    download.read_to_end(&mut Vec::new())?;
    line.clear();
    printed.read_to_string(&mut line)?;
    assert!(line.contains("[cancelled]"), "{line}");
    // The stream closes as the download future is dropped, before the
    // serving instance drops the surrounding staging directory.
    scratch.wait_for(&STATUS, |_| {
        names(&staging).is_ok_and(|files| files.is_empty())
    })?;
    assert_eq!(
        names(&scratch.path("data/runtime/plugins/staging"))?.len(),
        0
    );
    assert_eq!(instance.get("/")?, "a page");
    Ok(())
}
