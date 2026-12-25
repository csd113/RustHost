//! A change that is complete stays complete, whatever happens to its cleanup.
//! The cleanup fails here because a file of the old code cannot be read.

use std::os::unix::fs::PermissionsExt as _;

use rusthost::management::{Protected, Request, Response};

use super::{
    TestResult, Visitor, fs, install_thing,
    lifecycle::{
        empty_site, has_content, install, is_tidy, notes, pages, signs_in_again, state, versions,
        with_content,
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

/// Remove the application `pages` while a file of it cannot be read.
fn remove_unfinished(scratch: &Scratch) -> TestResult {
    let operator = Operator::new(scratch)?;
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
    Ok(())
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

    remove_unfinished(&scratch)?;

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

const RECORD: &str = "data/runtime/app/deployment.toml";
const ROLLBACK: &str = "data/runtime/app/rollback";
const REMOVED: &str = "data/runtime/app/removed";
/// Files of the operator in the new code: one is added, the other one edited.
const OWN: [(&str, &str); 2] = [
    ("public/own.txt", "the only copy"),
    ("public/index.html", "edited"),
];

/// A site with the application `pages`, whose update or removal was interrupted
/// after the code was replaced and before the commit. Returns the name of the
/// folder for the operator's files.
///
/// The journal and the folders are those of a real change that could not clean
/// up. Only the record, whose replacement is the commit, is again the old one.
fn interrupted(is_update: bool) -> TestResult<(Scratch, String)> {
    let scratch = empty_site()?;
    let mut instance = Instance::start(&scratch)?;
    scratch.ok(&install("install", &pages(&scratch, "pages", "1.0.0")?))?;
    let record = scratch.read(RECORD)?;
    let page = "public/index.html";
    if is_update {
        let second = pages(&scratch, "pages", "2.0.0")?;
        let operator = Operator::new(&scratch)?;
        let plan = operator.prepare_app(&second, "update")?;
        set_mode(&scratch, &format!("data/site/{page}"), 0o000)?;
        let without = Vec::new();
        operator.ask(Request::ApproveApp { plan, without })?;
    } else {
        set_mode(&scratch, &format!("data/site/{page}"), 0o000)?;
        remove_unfinished(&scratch)?;
    }
    instance.stop()?;
    set_mode(&scratch, &format!("{ROLLBACK}/site/{page}"), 0o644)?;
    scratch.write(RECORD, &record)?;
    let journal: toml::Table = toml::from_str(&scratch.read("data/runtime/app/journal.toml")?)?;
    let aside = journal.get("site").and_then(|site| site.get("aside"));
    let aside = aside.and_then(toml::Value::as_str).ok_or("no name")?;
    Ok((scratch, aside.to_owned()))
}

/// The old application runs as if nothing had happened, and every file of the
/// operator is in `folder`, where no visitor gets it.
fn is_undone(scratch: &Scratch, instance: &Instance, folder: &str) -> TestResult {
    wait_for_page(&mut Visitor::new(scratch), "/", "page pages 1.0.0")?;
    assert_eq!(state(scratch)?, ("active".to_owned(), "1.0.0".to_owned()));
    assert_eq!(
        scratch.read("data/site/public/index.html")?,
        "page pages 1.0.0"
    );
    assert!(scratch.read("data/site/app.toml")?.contains("1.0.0"));
    assert!(is_tidy(scratch)?);
    for (file, content) in OWN {
        assert_eq!(scratch.read(&format!("{folder}/{file}"))?, content);
    }
    for path in ["/own.txt", "/public/own.txt", "/app.toml"] {
        assert!(instance.get(path).is_err(), "{path}");
    }
    Ok(())
}

/// Detects files that somebody put into the new code while `RustHost` was
/// stopped, and that undoing the change deletes, wherever it was interrupted.
#[test]
fn an_undone_change_keeps_the_files_of_the_operator() -> TestResult {
    for step in [
        "swapped",
        "removal",
        "between the renames",
        "moved away",
        "moved away, and another folder",
        "old code is back",
        "one file is kept",
    ] {
        let (scratch, aside) = interrupted(step != "removal")?;
        let record = scratch.read(RECORD)?;
        let move_to = |from: &str, to: &str| fs::rename(scratch.path(from), scratch.path(to));
        let discarded = format!("{ROLLBACK}/discarded");
        if step == "between the renames" {
            // The new code never came, and somebody made a folder by hand.
            fs::remove_dir_all(scratch.path("data/site"))?;
        }
        for (file, content) in OWN {
            scratch.write(&format!("data/site/{file}"), content)?;
        }
        // An undo that was interrupted as well.
        if step.starts_with("moved away") || step == "old code is back" {
            move_to("data/site", &discarded)?;
        }
        if step == "moved away, and another folder" {
            scratch.write("data/site/public/own.txt", "another one")?;
        }
        if step == "old code is back" {
            move_to(&format!("{ROLLBACK}/site"), "data/site")?;
        }
        if step == "one file is kept" {
            fs::create_dir_all(scratch.path(&format!("{REMOVED}/{aside}/public")))?;
            let kept = format!("{REMOVED}/{aside}/public/own.txt");
            move_to("data/site/public/own.txt", &kept)?;
        }

        let folder = format!("{REMOVED}/{aside}");
        for _ in 0..2 {
            let mut instance = Instance::start(&scratch)?;
            is_undone(&scratch, &instance, &folder).map_err(|error| format!("{step}: {error}"))?;
            instance.stop()?;
            assert_eq!(scratch.read(RECORD)?, record, "{step}");
        }
        let mut kept = vec![aside.clone()];
        if step == "moved away, and another folder" {
            kept.push(format!("{aside}-2"));
            let second = scratch.read(&format!("{REMOVED}/{aside}-2/public/own.txt"))?;
            assert_eq!(second, "another one");
        } else if step != "between the renames" {
            // Files of the package can be had again, and are not kept.
            assert_eq!(names(&scratch.path(&folder))?, ["public"], "{step}");
        }
        assert_eq!(names(&scratch.path(REMOVED))?, kept, "{step}");
    }
    Ok(())
}

/// Detects an undo that deletes, overwrites or gives up the only copy of a file
/// if it cannot be kept, or that follows a link to put it elsewhere.
#[test]
fn an_undo_waits_until_the_files_can_be_kept() -> TestResult {
    let (scratch, aside) = interrupted(true)?;
    for (file, content) in OWN {
        scratch.write(&format!("data/site/{file}"), content)?;
    }
    fs::create_dir_all(scratch.path("elsewhere"))?;
    std::os::unix::fs::symlink(scratch.path("elsewhere"), scratch.path(REMOVED))?;
    for _ in 0..2 {
        let mut instance = Instance::start(&scratch)?;
        scratch.wait_for_text(&["app", "status"], STUCK)?;
        scratch.refused(&["app", "approve", "--yes"], STUCK)?;
        for path in ["/", "/own.txt", "/app.toml"] {
            assert!(instance.get(path).is_err(), "{path}");
        }
        assert!(scratch.ok(&["admin", "status"])?.contains("admin"));
        instance.stop()?;
        for (file, content) in OWN {
            let kept = scratch.read(&format!("{ROLLBACK}/discarded/{file}"))?;
            assert_eq!(kept, content);
        }
        assert_eq!(names(&scratch.path("elsewhere"))?.len(), 0);
    }

    // What is there already stays, and it goes on without a restart.
    let instance = Instance::start(&scratch)?;
    scratch.wait_for_text(&["app", "status"], STUCK)?;
    fs::remove_file(scratch.path(REMOVED))?;
    let taken = format!("{REMOVED}/{aside}/public/own.txt");
    scratch.write(&taken, "from before")?;
    scratch.ok(&["app", "approve", "--yes"])?;
    is_undone(&scratch, &instance, &format!("{REMOVED}/{aside}-2"))?;
    assert_eq!(scratch.read(&taken)?, "from before");
    Ok(())
}

/// Detects an undo that keeps the files but not the database and the schema
/// that belong to the old code, or that restores them only once.
#[test]
#[ignore = "needs the example application, built for wasm32-wasip2"]
fn an_undone_migration_keeps_the_files_of_the_operator() -> TestResult {
    let scratch = empty_site()?;
    let mut instance = Instance::start(&scratch)?;
    scratch.ok(&install("install", &notes(&scratch, "0.1.0", &[])?))?;
    let mut ann = with_content(&scratch)?;
    let (before, record) = (versions(&scratch)?, scratch.read(RECORD)?);
    let change = "UPDATE notes SET text = 'migrated';";
    let second = notes(&scratch, "0.2.0", &[("migrations/0002_more.sql", change)])?;
    let operator = Operator::new(&scratch)?;
    let plan = operator.prepare_app(&second, "update")?;
    set_mode(&scratch, "data/site/public/style.css", 0o000)?;
    let without = Vec::new();
    operator.ask(Request::ApproveApp { plan, without })?;
    drop(operator);
    instance.stop()?;
    let old = format!("{ROLLBACK}/site/public/style.css");
    set_mode(&scratch, &old, 0o644)?;
    // Everything but the commit has happened.
    scratch.write(RECORD, &record)?;
    assert_eq!(
        versions(&scratch)?,
        ("0.2.0".to_owned(), before.1.clone(), 2)
    );
    let own = [("own.txt", "the only copy"), ("style.css", "edited")];
    for (file, content) in own {
        scratch.write(&format!("data/site/public/{file}"), content)?;
    }

    scratch.write(REMOVED, "in the way")?;
    let mut instance = Instance::start(&scratch)?;
    scratch.wait_for_text(&["app", "status"], STUCK)?;
    instance.stop()?;
    fs::remove_file(scratch.path(REMOVED))?;
    let _instance = Instance::start(&scratch)?;
    has_content(&scratch, &mut ann)?;
    signs_in_again(&scratch)?;
    assert_eq!(versions(&scratch)?, before);
    assert_eq!(state(&scratch)?, ("active".to_owned(), "0.1.0".to_owned()));
    assert!(is_tidy(&scratch)?);
    let aside = names(&scratch.path(REMOVED))?;
    let aside = aside.first().ok_or("nothing was kept")?;
    for (file, content) in own {
        let kept = scratch.read(&format!("{REMOVED}/{aside}/public/{file}"))?;
        assert_eq!(kept, content);
    }
    assert_eq!(ann.get("/own.txt")?.status, 404);
    Ok(())
}
