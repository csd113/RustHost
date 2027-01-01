//! Application packages: from a folder to an installed application, to another
//! version of it, and to nothing. Those without a handler run everywhere.

use rusqlite::{Connection, OpenFlags};
use rusthost::management::{Protected, Request, Response};
use rusthost_package::id::PackageId;

use super::{
    TestResult, Visitor, approve, copy_folder, fs, install_thing, names, stored, test_app, wait,
    wait_for_page,
};
use crate::support::{Field as _, Instance, Operator, Scratch, sign};
use std::{path::Path, time::Duration};

const PLACEHOLDER: &str = "RustHost";

/// The native fixture exercises the engine's pause and journal boundaries.
/// It does not implement an archive format.
#[test]
#[ignore = "needs the example application, built for wasm32-wasip2"]
fn backup_coordinates_the_active_instance_and_startup_recovery() -> TestResult {
    let scratch = empty_site()?;
    let package = scratch.build(&super::Package::new(
        "rusthost-backup",
        "0.1.0",
        &["create", "preview", "restore", "recover"],
    ))?;
    scratch.ok(&super::install_all(&[&package]))?;
    let custom = scratch
        .read("data/settings.toml")?
        .replace("[site]", "[site]\ndirectory = \"pages\"");
    scratch.write("custom.toml", &custom)?;
    fs::rename(scratch.path("data/site"), scratch.path("data/pages"))?;
    let start = || {
        Instance::start_by(
            scratch.command(&["--headless", "--config", "custom.toml"]),
            &scratch,
        )
    };
    let mut instance = start()?;
    scratch.ok(&install("install", &notes(&scratch, "0.1.0", &[])?))?;
    let mut ann = with_content(&scratch)?;
    let restore = [
        "plugin",
        "call",
        "rusthost-backup.restore",
        "--config",
        "custom.toml",
    ];
    scratch.refused(&restore, "Stop RustHost first")?;
    let job = scratch.spawn(&["plugin", "call", "rusthost-backup.create"])?;
    let paused = scratch.path("data/plugins/rusthost-backup/state/paused");
    wait("snapshot", || Ok(Path::new(&paused).exists().then_some(())))?;
    assert_eq!(ann.get("/notes/1")?.status, 503);
    assert!(!Path::new(&scratch.path("data/app-data/notes/database.sqlite-wal")).exists());
    fs::remove_file(paused)?;
    let output = job.wait_with_output()?;
    assert!(
        output.status.success(),
        "{}",
        crate::support::printed(&output)
    );
    has_content(&scratch, &mut ann)?;
    instance.stop()?;
    // The CLI can disappear before its worker finishes.
    let worker = fs::File::options()
        .write(true)
        .open(scratch.path("data/runtime/backup.lock"))?;
    worker.try_lock()?;
    scratch.refused(&["--headless"], "already running")?;
    drop(worker);
    scratch.refused(&restore, "Restore incomplete")?;
    scratch.refused(&["--headless"], "same Backup package and --config path")?;
    let mut again = start()?;
    has_content(&scratch, &mut ann)?;
    again.stop()?;

    // The worker exchanged the site and removed its journal before replying.
    // A lost application record must not publish the private site as static.
    scratch.refused(&restore, "Restore incomplete")?;
    let deployment = "data/runtime/app/deployment.toml";
    let record = scratch.read(deployment)?;
    fs::rename(scratch.path("data/pages"), scratch.path("previous"))?;
    copy_folder(
        Path::new(&scratch.path("previous")),
        Path::new(&scratch.path("data/pages")),
    )?;
    fs::remove_file(scratch.path("data/plugins/rusthost-backup/state/journal.json"))?;
    fs::remove_file(scratch.path(deployment))?;
    scratch.refused(
        &["--headless", "--config", "custom.toml"],
        "Unexpected application change",
    )?;
    let published = record.replace("state = \"active\"", "state = \"unavailable\"");
    assert_ne!(record, published);
    scratch.write(deployment, &published)?;
    let _recovered = start()?;
    has_content(&scratch, &mut ann)?;
    assert!(!Path::new(&scratch.path("data/runtime/app/restore.toml")).exists());
    Ok(())
}

fn page_manifest(id: &str, version: &str) -> String {
    format!("format = 1\nid = \"{id}\"\nname = \"Pages\"\nversion = \"{version}\"\n")
}

/// Build a package of files only. Its page says which one it is.
pub fn pages(scratch: &Scratch, id: &str, version: &str) -> TestResult<String> {
    let folder = format!("source-{id}-{version}");
    scratch.write(&format!("{folder}/app.toml"), &page_manifest(id, version))?;
    scratch.write(
        &format!("{folder}/public/index.html"),
        &format!("page {id} {version}"),
    )?;
    scratch.write(&format!("{folder}/assets/private.txt"), "private")?;
    build(scratch, &folder)
}

/// Build the Notes example as `version`, with more files.
pub fn notes(scratch: &Scratch, version: &str, more: &[(&str, &str)]) -> TestResult<String> {
    let folder = format!("source-notes-{version}");
    copy_folder(
        Path::new("tests/fixtures/notes/app"),
        Path::new(&scratch.path(&folder)),
    )?;
    let manifest = scratch.read(&format!("{folder}/app.toml"))?;
    let schema = 1 + more
        .iter()
        .filter(|(name, _)| name.starts_with("migrations/"))
        .count();
    let manifest = manifest
        .replace("version = \"0.1.0\"", &format!("version = \"{version}\""))
        .replace("schema = 1", &format!("schema = {schema}"));
    scratch.write(&format!("{folder}/app.toml"), &manifest)?;
    for (name, content) in more {
        scratch.write(&format!("{folder}/{name}"), content)?;
    }
    fs::create_dir_all(scratch.path(&format!("{folder}/handlers")))?;
    fs::copy(
        test_app("notes")?,
        scratch.path(&format!("{folder}/handlers/app.wasm")),
    )?;
    build(scratch, &folder)
}

pub fn build(scratch: &Scratch, folder: &str) -> TestResult<String> {
    let built = scratch.json(&["package", "build", folder, "--out", "packages"])?;
    let file = built.text("/file");
    scratch.ok(&["package", "validate", &file])?;
    Ok(scratch.path(&file))
}

pub fn empty_site() -> TestResult<Scratch> {
    let scratch = Scratch::new("")?;
    fs::remove_file(scratch.path("data/site/index.html"))?;
    Ok(scratch)
}

pub const fn install<'a>(action: &'a str, file: &'a str) -> [&'a str; 4] {
    ["app", action, file, "--yes"]
}

pub fn state(scratch: &Scratch) -> TestResult<(String, String)> {
    let status = scratch.json(&["app", "status"])?;
    Ok((status.text("/data/state"), status.text("/data/app/version")))
}

/// Nothing of an unfinished change is left.
pub fn is_tidy(scratch: &Scratch) -> TestResult<bool> {
    Ok(names(&scratch.path("data/runtime/app/staging"))?.is_empty()
        && !Path::new(&scratch.path("data/runtime/app/rollback")).exists()
        && !Path::new(&scratch.path("data/runtime/app/journal.toml")).exists())
}

/// Detects an installation over somebody's website, a package that is served or
/// taken from a site with other content, and a dropped package that disappears
/// although it was not installed.
#[test]
fn only_an_empty_site_takes_a_package() -> TestResult {
    let scratch = Scratch::new("")?;
    let package = pages(&scratch, "pages", "1.0.0")?;
    let bytes = fs::read(&package)?;
    let mut instance = Instance::start(&scratch)?;
    scratch.refused(&install("install", &package), "the site folder has content")?;
    assert_eq!(instance.get("/")?, "a page");
    scratch.refused(&install("update", &package), "no application is installed")?;
    instance.stop()?;

    // A drop next to other content changes nothing, and is never served.
    let dropped = scratch.path("data/site/Pages.RHA");
    fs::write(&dropped, &bytes)?;
    scratch.write("data/site/files/other.rha", "a download")?;
    let mut instance = Instance::start(&scratch)?;
    scratch.wait_for_text(&["app", "status"], "has other content")?;
    assert_eq!(instance.get("/")?, "a page");
    for path in [
        "/Pages.RHA",
        "/pages.rha",
        "/Pages%2eRHA",
        "/files/../Pages.RHA",
    ] {
        assert!(instance.get(path).is_err(), "{path}");
    }
    assert_eq!(instance.get("/files/other.rha")?, "a download");
    instance.stop()?;

    // Two at once are ambiguous, and a damaged one is not a package.
    fs::remove_file(scratch.path("data/site/index.html"))?;
    fs::remove_dir_all(scratch.path("data/site/files"))?;
    fs::write(scratch.path("data/site/b.rha"), &bytes)?;
    let mut instance = Instance::start(&scratch)?;
    scratch.wait_for_text(&["app", "status"], "more than one package")?;
    assert!(instance.get("/b.rha").is_err());
    instance.stop()?;
    fs::remove_file(scratch.path("data/site/b.rha"))?;
    fs::write(&dropped, bytes.get(..bytes.len() / 2).ok_or("no package")?)?;
    let mut instance = Instance::start(&scratch)?;
    scratch.wait_for_text(&["app", "status"], "was not installed")?;
    assert!(Path::new(&dropped).exists());
    instance.stop()?;

    // Alone, and with nothing to ask for, it is installed.
    fs::write(&dropped, &bytes)?;
    let instance = Instance::start(&scratch)?;
    wait("the installation", || {
        Ok(instance
            .get("/")
            .is_ok_and(|page| page == "page pages 1.0.0")
            .then_some(()))
    })?;
    for path in [
        "/Pages.RHA",
        "/app.toml",
        "/package.sums",
        "/assets/private.txt",
    ] {
        assert!(instance.get(path).is_err(), "{path}");
    }
    assert!(!Path::new(&dropped).exists());
    // The file itself was not lost.
    let kept = names(&scratch.path("data/runtime/app/imported"))?;
    assert_eq!(kept.len(), 1, "{kept:?}");
    assert!(is_tidy(&scratch)?);
    scratch.refused(
        &install("install", &package),
        "an application is already installed",
    )?;
    Ok(())
}

/// A development reload must move the baseline used to classify the next
/// package, even across a restart. A package update exercises a different path.
#[test]
fn an_unpacked_reload_records_the_running_version() -> TestResult {
    let scratch = empty_site()?;
    let intermediate = pages(&scratch, "pages", "2.0.0")?;
    scratch.write("data/site/public/index.html", "development")?;
    let edit =
        |version: &str| scratch.write("data/site/app.toml", &page_manifest("pages", version));
    edit("1.0.0")?;
    let mut instance = Instance::start(&scratch)?;
    approve(&scratch)?;
    edit("2.0.1")?;
    Operator::new(&scratch)?.ask(Request::ReloadApp)?;
    assert_eq!(state(&scratch)?.1, "2.0.1");
    for record in [
        "data/runtime/app/deployment.toml",
        "data/app-data/pages/owner.toml",
    ] {
        assert!(scratch.read(record)?.contains("version = \"2.0.1\""));
    }
    instance.stop()?;
    let _instance = Instance::start(&scratch)?;
    assert_eq!(state(&scratch)?.1, "2.0.1");
    scratch.refused(&install("update", &intermediate), "is older")?;
    edit("2.0.0")?;
    assert!(Operator::new(&scratch)?.ask(Request::ReloadApp).is_err());
    assert_eq!(state(&scratch)?.0, "unavailable");
    scratch.refused(&["app", "approve", "--yes"], "is older")?;
    Ok(())
}

/// Detects another application, version or publisher that takes the place of the
/// installed one, an approval that covers something else than was shown, and
/// files of the operator that a change deletes.
#[test]
fn only_the_same_application_replaces_it() -> TestResult {
    let scratch = empty_site()?;
    let instance = Instance::start(&scratch)?;
    let (one, two) = (
        pages(&scratch, "pages", "1.0.0")?,
        pages(&scratch, "pages", "2.0.0")?,
    );
    let other = pages(&scratch, "other", "3.0.0")?;
    // The name of a file means nothing.
    let renamed = scratch.path("packages/pages-3.0.0.rha");
    fs::copy(&other, &renamed)?;
    scratch.ok(&install("install", &one))?;
    assert_eq!(instance.get("/")?, "page pages 1.0.0");

    let wrong_app = "this package is for other, but pages is installed";
    scratch.refused(&install("update", &renamed), wrong_app)?;
    scratch.refused(&install("update", &one), "pages 1.0.0 is already installed")?;
    let newer = "version 2.0.0 is newer than the installed version (1.0.0). Use Update";
    scratch.refused(&install("downgrade", &two), newer)?;
    let publisher = scratch.key("publisher.key")?;
    let signed = pages(&scratch, "pages", "2.0.1")?;
    sign(&signed, &publisher)?;
    scratch.refused(&install("update", &signed), "unknown publisher")?;

    scratch.write("data/site/public/index.html", "edited")?;
    scratch.write("data/site/public/own.txt", "mine")?;
    // Without a yes, nothing changes.
    scratch.refused(&["app", "update", &two], "Add --yes")?;
    assert_eq!(state(&scratch)?, ("active".to_owned(), "1.0.0".to_owned()));
    assert!(is_tidy(&scratch)?);
    let done = scratch.ok(&install("update", &two))?;
    assert!(done.contains("own.txt"), "{done}");
    assert_eq!(instance.get("/")?, "page pages 2.0.0");
    assert!(instance.get("/own.txt").is_err());
    let aside = names(&scratch.path("data/runtime/app/removed"))?;
    let aside = aside.first().ok_or("nothing was set aside")?;
    for (name, content) in [("index.html", "edited"), ("own.txt", "mine")] {
        let kept = scratch.read(&format!("data/runtime/app/removed/{aside}/public/{name}"))?;
        assert_eq!(kept, content);
    }

    let older = "version 1.0.0 is older than the installed version (2.0.0). Use Downgrade";
    scratch.refused(&install("update", &one), older)?;
    scratch.ok(&install("downgrade", &one))?;
    assert_eq!(instance.get("/")?, "page pages 1.0.0");

    // From the first signed version on, all have to be from this publisher.
    let trusted = [
        "app",
        "update",
        &signed,
        "--trust-key",
        &publisher.public,
        "--yes",
    ];
    scratch.ok(&trusted)?;
    let unsigned = pages(&scratch, "pages", "2.1.0")?;
    scratch.refused(&install("update", &unsigned), "this package is not signed")?;
    let stranger = scratch.key("stranger.key")?;
    sign(&unsigned, &stranger)?;
    let foreign = [
        "app",
        "update",
        &unsigned,
        "--trust-key",
        &stranger.public,
        "--yes",
    ];
    scratch.refused(&foreign, "signing keys differ. Installed pages key")?;
    assert_eq!(state(&scratch)?, ("active".to_owned(), "2.0.1".to_owned()));
    let signed = pages(&scratch, "pages", "2.2.0")?;
    sign(&signed, &publisher)?;
    scratch.ok(&install("update", &signed))?;
    assert_eq!(instance.get("/")?, "page pages 2.2.0");

    // What was shown is approved, and nothing that came later.
    let operator = Operator::new(&scratch)?;
    let first = operator.prepare_app(&other, "update");
    assert!(first.is_err());
    let next = pages(&scratch, "pages", "2.3.0")?;
    sign(&next, &publisher)?;
    let shown = operator.prepare_app(&next, "update")?;
    let staged = names(&scratch.path("data/runtime/app/staging"))?;
    let staged = staged.first().ok_or("nothing is staged")?;
    scratch.write(
        &format!("data/runtime/app/staging/{staged}/site/public/index.html"),
        "changed later",
    )?;
    let approval = Request::ApproveApp {
        plan: shown,
        without: Vec::new(),
    };
    let refused = operator.ask(approval).err().ok_or("it was accepted")?;
    assert!(
        refused.to_string().contains("was changed after"),
        "{refused}"
    );
    assert_eq!(instance.get("/")?, "page pages 2.2.0");
    let shown = operator.prepare_app(&next, "update")?;
    operator.ask(Request::DiscardApp {
        plan: shown.clone(),
    })?;
    assert!(is_tidy(&scratch)?);
    let late = Request::ApproveApp {
        plan: shown,
        without: Vec::new(),
    };
    assert!(operator.ask(late).is_err());
    assert_eq!(instance.get("/")?, "page pages 2.2.0");
    Ok(())
}

/// Detects a removal or deletion without the password, with a used approval, or
/// with one that was given for something else; and one that takes more than it
/// says.
#[test]
fn removal_and_deletion_need_the_password_each_time() -> TestResult {
    let scratch = empty_site()?;
    let instance = Instance::start(&scratch)?;
    let package = pages(&scratch, "pages", "1.0.0")?;
    scratch.ok(&install("install", &package))?;
    scratch.write("data/app-data/other/files/keep.txt", "not yours")?;
    scratch.write("data/app-data/pages/files/note.txt", "kept")?;
    // Neither --yes nor a pipe is a password.
    scratch.refused(&["app", "remove", "pages", "--yes"], "typed in a terminal")?;

    let operator = Operator::new(&scratch)?;
    let id: PackageId = "pages".parse()?;
    let authorize = |action: Protected, password: &str| {
        let password = password.to_owned();
        match operator.ask(Request::Authorize { action, password })? {
            Response::Authorized { approval } => Ok(approval),
            _ => TestResult::Err("no approval".into()),
        }
    };
    let remove = |approval: &str| {
        operator.ask(Request::RemoveApp {
            id: id.clone(),
            approval: approval.to_owned(),
        })
    };
    let delete = |typed: &str, approval: &str| {
        operator.ask(Request::DeleteAppData {
            id: id.clone(),
            typed: typed.to_owned(),
            approval: approval.to_owned(),
        })
    };
    let may_remove = || Protected::RemoveApp(id.clone());
    let may_delete = || Protected::DeleteAppData(id.clone());

    assert!(authorize(may_remove(), "wrong").is_err());
    assert!(remove("").is_err());
    let for_another = authorize(Protected::RemoveApp("other".parse()?), "admin")?;
    assert!(remove(&for_another).is_err());
    let for_deletion = authorize(may_delete(), "admin")?;
    assert!(remove(&for_deletion).is_err());
    assert_eq!(instance.get("/")?, "page pages 1.0.0");
    // Data of an installed application cannot be deleted.
    let approval = authorize(may_delete(), "admin")?;
    assert!(delete("pages", &approval).is_err());

    let approval = authorize(may_remove(), "admin")?;
    remove(&approval)?;
    assert!(instance.get("/")?.contains(PLACEHOLDER));
    assert_eq!(state(&scratch)?.0, "empty");
    assert_eq!(names(&scratch.path("data/site"))?, ["index.html"]);
    assert_eq!(scratch.read("data/app-data/pages/files/note.txt")?, "kept");
    assert!(is_tidy(&scratch)?);

    // A generic installation confirmation cannot downgrade retained data.
    let older = pages(&scratch, "pages", "0.9.0")?;
    let review = scratch.refused(&install("install", &older), "Use app downgrade")?;
    assert!(review.contains("DOWNGRADE from 1.0.0"), "{review}");
    assert_eq!(state(&scratch)?.0, "empty");
    scratch.ok(&install("downgrade", &older))?;
    assert_eq!(instance.get("/")?, "page pages 0.9.0");
    assert_eq!(scratch.read("data/app-data/pages/files/note.txt")?, "kept");
    remove(&authorize(may_remove(), "admin")?)?;

    // It comes back with its data. Its approval was used up.
    scratch.ok(&install("install", &package))?;
    assert!(remove(&approval).is_err());
    remove(&authorize(may_remove(), "admin")?)?;

    let approval = authorize(may_delete(), "admin")?;
    assert!(delete("page", &approval).is_err());
    // A mistyped ID must use up the authorization too.
    assert!(delete("pages", &approval).is_err());
    assert_eq!(scratch.read("data/app-data/pages/files/note.txt")?, "kept");
    let approval = authorize(may_delete(), "admin")?;
    delete("pages", &approval)?;
    assert!(delete("pages", &approval).is_err());
    assert_eq!(names(&scratch.path("data/app-data"))?, ["other"]);
    assert_eq!(
        scratch.read("data/app-data/other/files/keep.txt")?,
        "not yours"
    );
    assert!(scratch.ok(&["admin", "status"])?.contains("admin"));
    Ok(())
}

/// Somebody with an account, a note, a photo and a changed setting.
pub fn with_content(scratch: &Scratch) -> TestResult<Visitor> {
    let mut ann = Visitor::new(scratch);
    ann.post("/account", "name=ann&password=correct+horse")?;
    ann.upload("/notes", "remember this", "a photo")?;
    scratch.ok(&["app", "settings", "--set", "open_registration=false"])?;
    has_content(scratch, &mut ann)?;
    Ok(ann)
}

pub fn has_content(scratch: &Scratch, ann: &mut Visitor) -> TestResult {
    wait_for_page(ann, "/notes/1", "remember this")?;
    assert_eq!(ann.get("/notes/1/file")?.body, "a photo");
    let settings = scratch.json(&["app", "settings"])?;
    let setting = settings.item("/data", "key", "open_registration");
    assert_eq!(setting.text("/value"), "false");
    let refused = Visitor::new(scratch).post("/account", "name=ben&password=battery+staple")?;
    assert_ne!(refused.status, 303, "registration is open again");
    Ok(())
}

/// The account and all of its content, not only the session from before.
pub fn signs_in_again(scratch: &Scratch) -> TestResult {
    let mut ann = Visitor::new(scratch);
    let form = "name=ann&password=correct+horse";
    assert_eq!(ann.post("/session", form)?.status, 303);
    has_content(scratch, &mut ann)
}

/// What the application, its record and its database say of the version.
pub fn versions(scratch: &Scratch) -> TestResult<(String, String, u32)> {
    let manifest = scratch.read("data/site/app.toml")?;
    let line = |text: &str| {
        text.lines()
            .find(|line| line.starts_with("version = "))
            .map(|line| line.replace("version = ", "").replace('"', ""))
    };
    let record = scratch.read("data/runtime/app/deployment.toml")?;
    Ok((
        line(&manifest).ok_or("no version")?,
        line(&record).ok_or("no record")?,
        applied(scratch)?,
    ))
}

pub fn applied(scratch: &Scratch) -> TestResult<u32> {
    let database = Connection::open_with_flags(
        scratch.path("data/app-data/notes/database.sqlite"),
        OpenFlags::SQLITE_OPEN_READ_ONLY,
    )?;
    let query = "SELECT count(*) FROM _rusthost_migrations";
    Ok(database.query_row(query, (), |row| row.get(0))?)
}

/// Detects an update or downgrade that loses data, leaves code and schema of
/// different versions, keeps a site down, or gives more than was approved.
#[test]
#[ignore = "needs the example application, built for wasm32-wasip2"]
fn versions_change_with_their_data() -> TestResult {
    let scratch = empty_site()?;
    let instance = Instance::start(&scratch)?;
    install_thing(&scratch)?;
    let first = notes(&scratch, "0.1.0", &[])?;
    scratch.ok(&["app", "install", &first, "--without", "thing", "--yes"])?;
    let mut ann = with_content(&scratch)?;
    assert_ne!(ann.get("/greeting")?.status, 200, "it was declined");

    // Compatible, so it can go both ways.
    let second = notes(&scratch, "0.1.1", &[("public/new.txt", "new")])?;
    scratch.ok(&install("update", &second))?;
    assert_eq!(instance.get("/new.txt")?, "new");
    assert_ne!(ann.get("/greeting")?.status, 200, "it is still declined");
    has_content(&scratch, &mut ann)?;
    scratch.ok(&install("downgrade", &first))?;
    assert!(instance.get("/new.txt").is_err());
    has_content(&scratch, &mut ann)?;
    let before = versions(&scratch)?;
    assert_eq!(before, ("0.1.0".to_owned(), "0.1.0".to_owned(), 1));

    // A migration that fails halfway.
    let broken = "DELETE FROM notes; INSERT INTO missing VALUES (1);";
    let broken = notes(&scratch, "0.2.0", &[("migrations/0002_more.sql", broken)])?;
    let shown = scratch.refused(
        &install("update", &broken),
        "The previous version is running again",
    )?;
    assert!(
        shown.contains("New migrations of the database: 1"),
        "{shown}"
    );
    assert_eq!(versions(&scratch)?, before);
    assert!(is_tidy(&scratch)?);
    has_content(&scratch, &mut ann)?;

    // A handler that is none.
    let folder = "source-notes-0.2.0";
    scratch.write(&format!("{folder}/handlers/app.wasm"), "not a program")?;
    scratch.refused(
        &["package", "build", folder, "--out", "packages"],
        "handler",
    )?;

    let more = "ALTER TABLE notes ADD COLUMN colour TEXT NOT NULL DEFAULT 'red';";
    let third = notes(&scratch, "0.3.0", &[("migrations/0002_more.sql", more)])?;
    // Another writer keeps the WAL alive after RustHost closes its writer.
    // Refuse before recording an incomplete migration fingerprint.
    let outside = Connection::open(scratch.path("data/app-data/notes/database.sqlite"))?;
    outside.execute_batch("PRAGMA wal_autocheckpoint=0; CREATE TABLE extra(value TEXT);")?;
    scratch.refused(&install("update", &third), "not closed cleanly")?;
    assert!(is_tidy(&scratch)?);
    drop(outside);
    has_content(&scratch, &mut ann)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        // The migration works, and then the new code cannot take its place.
        let data = scratch.path("data");
        fs::set_permissions(&data, fs::Permissions::from_mode(0o555))?;
        let refused = scratch.refused(&install("update", &third), "The previous version");
        fs::set_permissions(&data, fs::Permissions::from_mode(0o755))?;
        refused?;
        assert_eq!(versions(&scratch)?, before);
        has_content(&scratch, &mut ann)?;
        signs_in_again(&scratch)?;
        assert!(is_tidy(&scratch)?);
    }
    scratch.ok(&["app", "update", &third, "--with", "thing", "--yes"])?;
    assert_eq!(
        versions(&scratch)?,
        ("0.3.0".to_owned(), "0.3.0".to_owned(), 2)
    );
    assert_eq!(ann.get("/greeting")?.status, 200, "it was allowed now");
    has_content(&scratch, &mut ann)?;
    for path in [
        "/migrations/0002_more.sql",
        "/handlers/app.wasm",
        "/app.toml",
    ] {
        assert_eq!(ann.get(path)?.status, 404, "{path}");
    }

    // The older version does not know the newer database.
    scratch.refused(&install("downgrade", &first), "never reverses a migration")?;
    assert_eq!(
        versions(&scratch)?,
        ("0.3.0".to_owned(), "0.3.0".to_owned(), 2)
    );
    has_content(&scratch, &mut ann)?;
    assert_eq!(stored(&scratch, "notes")?, 1);
    Ok(())
}

/// Detects code and schema of different versions after a crash between the
/// commit of the migration and the activation of the new code.
#[test]
#[ignore = "needs the example application, built for wasm32-wasip2"]
fn a_crash_after_the_migration_undoes_the_update() -> TestResult {
    // Copying so much from the log into the database takes a moment after the
    // commit, and the engine is stopped then. A fast disk needs more of it.
    for blocks in [250, 500, 700] {
        let scratch = empty_site()?;
        let mut instance = Instance::start(&scratch)?;
        scratch.ok(&install("install", &notes(&scratch, "0.1.0", &[])?))?;
        let mut ann = with_content(&scratch)?;
        let before = versions(&scratch)?;
        let much = format!(
            "UPDATE notes SET text = 'migrated'; CREATE TABLE more (a BLOB); INSERT INTO more \
             WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n LIMIT {blocks}) \
             SELECT randomblob(1000000) FROM n;"
        );
        let second = notes(&scratch, "0.2.0", &[("migrations/0002_more.sql", &much)])?;
        let mut update = scratch.spawn(&install("update", &second))?;
        // From here on the engine has the database for itself, and a reader does
        // not disturb it.
        let copy = scratch.path("data/runtime/app/rollback/database.sqlite");
        wait("the copy", || {
            if update.try_wait()?.is_some() {
                return Err("the update ended early".into());
            }
            Ok(Path::new(&copy).exists().then_some(()))
        })?;
        while applied(&scratch).unwrap_or(0) < 2 && update.try_wait()?.is_none() {
            std::thread::sleep(Duration::from_millis(1));
        }
        instance.stop()?;
        update.wait()?;
        let exists = |name: &str| Path::new(&scratch.path(name)).exists();
        let has_journal = exists("data/runtime/app/journal.toml");
        // The engine was faster, and had begun to replace the code: the old one is
        // in the rollback folder, and the new one is not in place yet,
        if !exists("data/site") && exists("data/runtime/app/rollback/site") {
            assert!(has_journal);
            continue;
        }
        let (code, record, schema) = versions(&scratch)?;
        assert_eq!(schema, 2, "the migration was committed");
        // or it is, with or without its record.
        if code == "0.2.0" {
            assert!(record == code || (record == before.1 && has_journal));
            continue;
        }
        assert_eq!((&code, &record), (&before.0, &before.1));
        assert!(has_journal);

        let instance = Instance::start(&scratch)?;
        has_content(&scratch, &mut ann)?;
        signs_in_again(&scratch)?;
        assert_eq!(versions(&scratch)?, before);
        assert_eq!(state(&scratch)?, ("active".to_owned(), "0.1.0".to_owned()));
        assert!(is_tidy(&scratch)?);
        // The same update works afterwards.
        scratch.ok(&install("update", &second))?;
        wait_for_page(&mut ann, "/notes/1", "migrated")?;
        assert_eq!(ann.get("/notes/1/file")?.body, "a photo");
        assert_eq!(versions(&scratch)?.2, 2);
        drop(instance);
        return Ok(());
    }
    Err("the engine was always faster than this test".into())
}

/// Detects a dropped application that starts, or gets rights, before somebody
/// agreed; and one that keeps an empty site from working.
#[test]
#[ignore = "needs the example application, built for wasm32-wasip2"]
fn a_dropped_application_waits_for_its_approval() -> TestResult {
    let scratch = empty_site()?;
    let package = notes(&scratch, "0.1.0", &[])?;
    fs::copy(&package, scratch.path("data/site/notes.rha"))?;
    let _instance = Instance::start(&scratch)?;
    scratch.wait_for(&["app", "status"], |status| {
        status.text("/data/state") == "awaiting-approval"
    })?;
    let mut visitor = Visitor::new(&scratch);
    assert_eq!(visitor.get("/notes.rha")?.status, 403);
    for path in ["/notes", "/app.toml", "/style.css"] {
        assert_eq!(visitor.get(path)?.status, 404, "{path}");
    }
    assert!(!Path::new(&scratch.path("data/app-data/notes")).exists());
    scratch.ok(&["app", "cancel", "--yes"])?;
    assert!(Path::new(&scratch.path("data/site/notes.rha")).exists());
    assert!(is_tidy(&scratch)?);
    approve(&scratch)?;
    assert_eq!(state(&scratch)?, ("active".to_owned(), "0.1.0".to_owned()));
    assert_eq!(visitor.get("/style.css")?.status, 200);
    assert_eq!(visitor.get("/notes.rha")?.status, 404);
    Ok(())
}

/// File-system identity in a synthetic interrupted deletion record.
fn directory_id(path: &Path) -> TestResult<String> {
    #[cfg(unix)]
    let (volume, index) = {
        use std::os::unix::fs::MetadataExt as _;
        let meta = path.metadata()?;
        (meta.dev(), meta.ino())
    };
    #[cfg(windows)]
    let (volume, index) = {
        use std::os::windows::fs::OpenOptionsExt as _;
        let folder = fs::File::options()
            .read(true)
            .custom_flags(0x0200_0000)
            .open(path)?;
        let info = winapi_util::file::information(&folder)?;
        (info.volume_serial_number(), info.file_index())
    };
    Ok(format!("{volume:016x}{index:016x}"))
}

/// A name (even a well-formed private name) is not the operator's approval.
/// A restore can also put a fresh directory back under the original ID.
#[test]
fn deletion_recovery_needs_matching_evidence_and_preserves_restored_data() -> TestResult {
    const TICKET: &str = "data/runtime/app/deletion.toml";
    const TOKEN: &str = "00112233445566778899aabbccddeeff";
    let retired = format!("data/app-data/.deleted-{TOKEN}");
    let proof = format!("id = \"pages\"\ntoken = \"{TOKEN}\"\n");
    for phase in [
        "no record",
        "before marker",
        "before move",
        "moved",
        "missing marker",
        "copied marker",
        "wrong marker",
        "restored",
        "empty",
        "finished",
    ] {
        let scratch = empty_site()?;
        for name in [".deleted-old-backup", ".deleted-0123456789ab"] {
            scratch.write(&format!("data/app-data/{name}/copy"), "not approved")?;
        }
        let original = "data/app-data/pages";
        let dir = if phase.starts_with("before") {
            original
        } else {
            &retired
        };
        if phase == "empty" {
            fs::create_dir_all(scratch.path(dir))?;
        } else if phase != "finished" {
            scratch.write(&format!("{dir}/payload"), "target")?;
            let binding = match phase {
                "before marker" | "missing marker" => None,
                "wrong marker" => Some("wrong operation"),
                _ => Some(proof.as_str()),
            };
            if let Some(binding) = binding {
                scratch.write(&format!("{dir}/.rusthost-deletion"), binding)?;
            }
        }
        if phase != "no record" {
            let cleared = phase == "empty" || phase == "finished";
            let target = if phase == "finished" {
                "0".repeat(32)
            } else {
                directory_id(Path::new(&scratch.path(dir)))?
            };
            scratch.write(
                TICKET,
                &format!("{proof}target = {target:?}\ncleared = {cleared}\n"),
            )?;
        }
        if phase == "copied marker" {
            fs::rename(scratch.path(dir), scratch.path("approved"))?;
            scratch.write(&format!("{dir}/payload"), "target")?;
            scratch.write(&format!("{dir}/.rusthost-deletion"), &proof)?;
        }
        if phase == "restored" {
            scratch.write(&format!("{original}/payload"), "restored")?;
        }
        for _ in 0..2 {
            let mut instance = Instance::start(&scratch)?;
            scratch.ok(&["app", "status"])?;
            // Status is available while cleanup is still running. This
            // request must take the same change lock as recovery.
            scratch.refused(
                &["app", "cancel", "--yes", "--publish-files"],
                "this site already serves static files",
            )?;
            instance.stop()?;
            for name in [".deleted-old-backup", ".deleted-0123456789ab"] {
                assert_eq!(
                    scratch.read(&format!("data/app-data/{name}/copy"))?,
                    "not approved",
                    "{phase}"
                );
            }
            match phase {
                "no record" | "before marker" | "missing marker" | "copied marker"
                | "wrong marker" | "restored" => {
                    assert_eq!(
                        scratch.read(&format!("{dir}/payload"))?,
                        "target",
                        "{phase}"
                    );
                    if phase == "restored" {
                        assert_eq!(scratch.read(&format!("{original}/payload"))?, "restored");
                    }
                }
                _ => {
                    for name in [original, &retired, TICKET] {
                        assert!(
                            !Path::new(&scratch.path(name)).exists(),
                            "{phase} left {name}"
                        );
                    }
                }
            }
        }
    }
    Ok(())
}

/// A component can initialize even if it exports no routes or tasks. The
/// normal dynamic drop also requests grants and would miss this case.
#[test]
#[ignore = "needs the test application, built for wasm32-wasip2"]
fn a_handler_alone_requires_approval() -> TestResult {
    let scratch = empty_site()?;
    scratch.write(
        "bare/app.toml",
        r#"format = 1
id = "bare"
name = "Bare"
version = "1.0.0"
[runtime]
type = "wasm"
api = "1.0"
module = "handlers/app.wasm"
"#,
    )?;
    fs::create_dir_all(scratch.path("bare/handlers"))?;
    fs::copy(test_app("probe")?, scratch.path("bare/handlers/app.wasm"))?;
    scratch.write("bare/public/index.html", "only after approval")?;
    let dropped = scratch.path("data/site/bare.rha");
    fs::copy(build(&scratch, "bare")?, &dropped)?;
    let database = scratch.path("data/app-data/bare/database.sqlite");
    for start in 1..=2 {
        let instance = Instance::start(&scratch)?;
        scratch.wait_for(&["app", "status"], |status| {
            matches!(
                status.text("/data/state").as_str(),
                "awaiting-approval" | "active"
            )
        })?;
        assert_eq!(state(&scratch)?.0, "awaiting-approval");
        assert!(Path::new(&dropped).is_file());
        assert!(!Path::new(&database).exists());
        assert!(!Path::new(&scratch.path("data/runtime/app/cache")).exists());
        assert!(instance.get("/").is_err());
        if start == 2 {
            approve(&scratch)?;
            assert_eq!(instance.get("/")?, "only after approval");
            assert_eq!(
                scratch
                    .json(&["app", "status"])?
                    .text("/data/app/has_handler"),
                "true"
            );
            assert!(Path::new(&database).is_file());
            assert!(Path::new(&scratch.path("data/runtime/app/cache")).exists());
        }
    }
    Ok(())
}
