//! Tor hosting by one command. A test plugin has the name of the real one.

use crate::support::{Field as _, Instance, Package, Scratch, TestResult, catalogue_host, names};

const PLUGIN: &str = "rusthost-arti";
const STATUS: [&str; 2] = ["tor", "status"];
const INSTALL: [&str; 3] = ["tor", "install", "--yes"];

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

    // Without a source, nobody is asked and the reason is told.
    assert!(scratch.ok(&STATUS)?.contains("Tor hosting: not installed"));
    scratch.refused(&INSTALL, "no official signing key yet")?;

    let later = scratch.build(&package("0.3.0", "watch").protocol(2))?;
    host.publish(&later, 1, &key)?;
    add("test", &host.url(), &stranger.public)?;
    scratch.refused(&INSTALL, "test: catalogue.json: the signature is not valid")?;
    scratch.ok(&["source", "remove", "test"])?;
    add("test", &host.url(), &key.public)?;
    scratch.refused(&INSTALL, "no stable version of rusthost-arti is offered")?;

    let first = host.publish(&scratch.build(&package("0.1.0", "watch"))?, 2, &key)?;
    host.publish(&scratch.build(&package("0.2.0-beta.1", "watch"))?, 3, &key)?;
    let shown = scratch.refused(&["tor", "install"], "Add --yes to confirm.")?;
    assert!(shown.contains("(rusthost-arti)"), "{shown}");
    let good = std::fs::read(&first)?;
    let mut damaged = good.clone();
    *damaged.last_mut().ok_or("the package is empty")? ^= 1;
    std::fs::write(&first, damaged)?;
    scratch.refused(&INSTALL, "does not match its catalogue")?;
    std::fs::write(&first, good)?;
    assert_eq!(names(&folder)?, Vec::<String>::new());

    // A catalogue that cannot be read might have offered the same plugin.
    add("silent", "https://localhost:1/catalogue.json", &key.public)?;
    scratch.refused(&INSTALL, "silent: localhost: cannot connect")?;
    scratch.ok(&["source", "remove", "silent"])?;
    assert_eq!(names(&folder)?, Vec::<String>::new());

    scratch.ok(&INSTALL)?;
    let tor = scratch.wait_for(&STATUS, |tor| tor.text("/data/state") == "running")?;
    assert_eq!(tor.text("/data/version"), "0.1.0");
    assert_eq!(tor.text("/data/enabled"), "true");

    // A version that does not start leaves the working one alone.
    scratch.write("data/plugins/rusthost-arti/state/identity", "mine")?;
    host.publish(&scratch.build(&package("0.4.0", "nonsense"))?, 4, &key)?;
    scratch.refused(&INSTALL, "rusthost-arti 0.4.0 failed")?;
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

    let scratch = Scratch::new("")?;
    // It accepts connections and never says anything.
    let silent = std::net::TcpListener::bind("127.0.0.1:0")?;
    let url = format!("https://localhost:{}/c.json", silent.local_addr()?.port());
    let key = scratch.key("publisher.key")?.public;
    scratch.ok(&[
        "source", "add", &url, "--name", "test", "--yes", "--key", &key,
    ])?;

    let instance = Instance::start(&scratch)?;
    let mut command = scratch.spawn(&INSTALL)?;
    let mut printed = BufReader::new(command.stderr.take().ok_or("no error output")?);
    let mut line = String::new();
    printed.read_line(&mut line)?;
    assert_eq!(line, "Downloading the catalogue of test\n");
    let (mut download, _) = silent.accept()?;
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
    assert_eq!(
        names(&scratch.path("data/runtime/plugins/staging"))?.len(),
        0
    );
    assert_eq!(instance.get("/")?, "a page");
    Ok(())
}
