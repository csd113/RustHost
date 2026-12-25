//! A change that is complete stays complete, whatever happens to its cleanup.
//! The cleanup fails here because a file of the old code cannot be read.

use std::os::unix::fs::PermissionsExt as _;

use rusthost::management::{Protected, Request, Response};

use super::{
    TestResult, Visitor, fs, install_thing,
    lifecycle::{
        empty_site, has_content, install, is_tidy, notes, pages, state, versions, with_content,
    },
    names, wait_for_page,
};
use crate::support::{Instance, Operator, Scratch};

/// What every refused change says.
const STUCK: &str = "could not be moved";

fn set_mode(scratch: &Scratch, file: &str, mode: u32) -> TestResult {
    let path = scratch.path(file);
    Ok(fs::set_permissions(path, fs::Permissions::from_mode(mode))?)
}

/// Detects a completed removal that a later start takes for an interrupted one:
/// it would bring the old code back over the new files of the operator.
#[test]
fn a_completed_removal_is_never_undone() -> TestResult {
    let scratch = empty_site()?;
    let mut instance = Instance::start(&scratch)?;
    scratch.ok(&install("install", &pages(&scratch, "pages", "1.0.0")?))?;
    scratch.write("data/site/public/own.txt", "mine")?;
    set_mode(&scratch, "data/site/public/index.html", 0o000)?;

    let operator = Operator::new(&scratch)?;
    let id = "pages".parse()?;
    let action = Protected::RemoveApp(id);
    let password = "admin".to_owned();
    let Response::Authorized { approval } =
        operator.ask(Request::Authorize { action, password })?
    else {
        return Err("no approval".into());
    };
    let id = "pages".parse()?;
    let refused = operator.ask(Request::RemoveApp { id, approval }).err();
    let refused = refused.ok_or("the cleanup did not fail")?.to_string();
    assert!(refused.contains(STUCK), "{refused}");
    drop(operator);

    // The operator goes on with another application.
    fs::remove_file(scratch.path("data/site/index.html"))?;
    let manifest = "format = 1\nid = \"next\"\nname = \"Next\"\nversion = \"1.0.0\"\n";
    scratch.write("data/site/app.toml", manifest)?;
    scratch.write("data/site/public/index.html", "the only copy")?;
    for _ in 0..2 {
        scratch.refused(&["app", "approve", "--yes"], STUCK)?;
        scratch.refused(&["app", "cancel", "--yes", "--publish-files"], STUCK)?;
        instance.stop()?;
        instance = Instance::start(&scratch)?;
        scratch.wait_for_text(&["app", "status"], STUCK)?;
        assert_eq!(
            scratch.read("data/site/public/index.html")?,
            "the only copy"
        );
        assert!(instance.get("/app.toml").is_err());
        assert!(scratch.ok(&["admin", "status"])?.contains("admin"));
    }

    // Once the file can be read, everything goes on by itself.
    let old = "data/runtime/app/rollback/site/public/index.html";
    set_mode(&scratch, old, 0o644)?;
    scratch.ok(&["app", "approve", "--yes"])?;
    assert_eq!(instance.get("/")?, "the only copy");
    assert!(is_tidy(&scratch)?);
    let aside = names(&scratch.path("data/runtime/app/removed"))?;
    let [aside] = aside.as_slice() else {
        return Err(format!("one folder was expected: {aside:?}").into());
    };
    let kept = scratch.read(&format!("data/runtime/app/removed/{aside}/public/own.txt"))?;
    assert_eq!(kept, "mine");
    Ok(())
}

/// Detects a completed update that a later start undoes, with everything that
/// visitors stored since.
#[test]
#[ignore = "needs the example application, built for wasm32-wasip2"]
fn a_completed_update_is_never_undone() -> TestResult {
    let scratch = empty_site()?;
    let mut instance = Instance::start(&scratch)?;
    install_thing(&scratch)?;
    let first = notes(&scratch, "0.1.0", &[])?;
    scratch.ok(&["app", "install", &first, "--without", "thing", "--yes"])?;
    let mut ann = with_content(&scratch)?;
    let more = "ALTER TABLE notes ADD COLUMN colour TEXT NOT NULL DEFAULT 'red';";
    let second = notes(&scratch, "0.2.0", &[("migrations/0002_more.sql", more)])?;
    let operator = Operator::new(&scratch)?;
    let plan = operator.prepare_app(&second, "update")?;
    set_mode(&scratch, "data/site/public/style.css", 0o000)?;
    operator.ask(Request::ApproveApp {
        plan,
        without: vec!["thing".to_owned()],
    })?;
    drop(operator);
    let after = ("0.2.0".to_owned(), "0.2.0".to_owned(), 2);
    assert_eq!(versions(&scratch)?, after);
    assert!(!is_tidy(&scratch)?, "the cleanup did not fail");
    ann.upload("/notes", "written later", "a second photo")?;

    let has_all = |ann: &mut Visitor| -> TestResult {
        has_content(&scratch, ann)?;
        wait_for_page(ann, "/notes/2", "written later")?;
        assert_eq!(ann.get("/notes/2/file")?.body, "a second photo");
        assert_eq!(versions(&scratch)?, after);
        assert_eq!(state(&scratch)?, ("active".to_owned(), "0.2.0".to_owned()));
        Ok(())
    };
    let third = notes(&scratch, "0.3.0", &[("migrations/0002_more.sql", more)])?;
    for _ in 0..2 {
        // Each of these would change the record. None interrupts the site.
        scratch.refused(&["app", "approve", "--yes"], STUCK)?;
        scratch.refused(&install("update", &third), STUCK)?;
        has_all(&mut ann)?;
        instance.stop()?;
        instance = Instance::start(&scratch)?;
        has_all(&mut ann)?;
    }
    // A failure is recorded without giving up the update.
    scratch.write("data/site/app.toml", "damaged")?;
    let operator = Operator::new(&scratch)?;
    assert!(operator.ask(Request::ReloadApp).is_err());
    drop(operator);
    assert!(scratch.ok(&["app", "status"])?.contains("unavailable"));
    instance.stop()?;
    fs::copy(
        scratch.path("source-notes-0.2.0/app.toml"),
        scratch.path("data/site/app.toml"),
    )?;
    let _instance = Instance::start(&scratch)?;
    has_all(&mut ann)?;

    let old = "data/runtime/app/rollback/site/public/style.css";
    set_mode(&scratch, old, 0o644)?;
    scratch.ok(&["app", "approve", "--yes"])?;
    assert!(is_tidy(&scratch)?);
    assert_eq!(ann.get("/greeting")?.status, 200, "it was allowed now");
    has_all(&mut ann)
}
