//! What an operator approves is what was shown, and an installed package leaves
//! the site only by its removal.

use std::{io::Write as _, process::Stdio};

use rusthost::management::{AppPlan, Request, Response};

use super::{
    TestResult, Visitor, fs, install_all, install_thing,
    lifecycle::{
        applied, build, empty_site, has_content, install, is_tidy, notes, pages, state, versions,
        with_content,
    },
    names,
};
use crate::{
    install_over,
    support::{Instance, Operator, Package, Scratch},
};

const SCHEMA: &str = r#"{"type":"object","additionalProperties":false,
"required":["title","token"],"properties":{"title":{"type":"string","title":"Title"},
"token":{"type":"string","x-secret":true,"title":"Token"}}}"#;

/// Build an application of files only whose manifest says more.
fn asking(scratch: &Scratch, manifest: &str) -> TestResult<String> {
    let head = "format = 1\nid = \"asking\"\nname = \"Asking\"\nversion = \"1.0.0\"\n";
    scratch.write("asking/app.toml", &format!("{head}{manifest}"))?;
    scratch.write("asking/public/index.html", "it runs")?;
    build(scratch, "asking")
}

fn needs(id: &str, required: bool) -> String {
    format!(
        "[[plugins]]\nid = \"{id}\"\nversion = \"^0.1\"\noperations = [\"{id}.bops\"]\n\
         required = {required}\nreason = \"Bops\"\n"
    )
}

fn preview(operator: &Operator) -> TestResult<AppPlan> {
    match operator.ask(Request::PreviewApp)? {
        Response::AppPlan(plan) => Ok(*plan),
        _ => Err("no plan was made".into()),
    }
}

fn approve(operator: &Operator, plan: &str) -> TestResult {
    let approval = Request::ApproveApp {
        plan: plan.to_owned(),
        without: Vec::new(),
    };
    operator.ask(approval).map(drop)
}

/// Why something was refused.
fn refusal(result: TestResult) -> TestResult<String> {
    Ok(result.err().ok_or("it was accepted")?.to_string())
}

/// Detects a way to end an installed package without its removal, which would
/// publish its private files without the administrator password.
#[test]
fn only_its_removal_ends_an_installed_package() -> TestResult {
    let scratch = empty_site()?;
    let instance = Instance::start(&scratch)?;
    scratch.ok(&install("install", &pages(&scratch, "pages", "1.0.0")?))?;
    let is_as_before = || -> TestResult {
        assert_eq!(instance.get("/")?, "page pages 1.0.0");
        for path in ["/app.toml", "/assets/private.txt", "/package.sums"] {
            assert!(instance.get(path).is_err(), "{path}");
        }
        Ok(())
    };
    let command = ["app", "cancel", "--yes", "--publish-files"];
    scratch.refused(&command, "app remove pages")?;
    is_as_before()?;
    // Whoever talks to the instance directly gets no further.
    let operator = Operator::new(&scratch)?;
    for publish_files in [false, true] {
        let cancelled = operator.ask(Request::CancelApp { publish_files });
        let refused = refusal(cancelled.map(drop))?;
        assert!(refused.contains("app remove pages"), "{refused}");
        is_as_before()?;
    }
    // Without a readable record, its own list of files says what it was.
    let record = "data/runtime/app/deployment.toml";
    let good = scratch.read(record)?;
    scratch.write(record, "damaged")?;
    let publish_files = true;
    assert!(operator.ask(Request::CancelApp { publish_files }).is_err());
    is_as_before()?;
    scratch.write(record, &good)?;
    assert_eq!(state(&scratch)?, ("active".to_owned(), "1.0.0".to_owned()));
    Ok(())
}

/// Detects a package that can never be installed because it needs a setting,
/// and a review that shows a value or accepts another package afterwards.
#[test]
fn a_package_waits_for_its_settings() -> TestResult {
    let scratch = empty_site()?;
    let instance = Instance::start(&scratch)?;
    scratch.write("asking/schemas/settings.json", SCHEMA)?;
    let package = asking(&scratch, "settings = \"schemas/settings.json\"\n")?;
    let shown = scratch.refused(&install("install", &package), "The package waits")?;
    assert!(shown.contains("setting title"), "{shown}");
    assert_eq!(state(&scratch)?.0, "awaiting-approval");
    let operator = Operator::new(&scratch)?;
    let first = preview(&operator)?;
    assert_eq!(first.problems.len(), 2, "{:?}", first.problems);
    assert!(approve(&operator, &first.plan).is_err());

    scratch.ok(&["app", "settings", "--set", "title=hello"])?;
    assert_eq!(preview(&operator)?.problems.len(), 1);
    let mut secret = scratch.command(&["app", "secret", "token"]);
    let mut secret = secret.stdin(Stdio::piped()).spawn()?;
    let mut input = secret.stdin.take().ok_or("no input")?;
    input.write_all(b"hunter-seven\n")?;
    drop(input);
    assert!(secret.wait()?.success());

    // The same package under the same name, and only its problems are gone.
    let second = preview(&operator)?;
    let solved = AppPlan {
        problems: Vec::new(),
        ..first
    };
    assert_eq!(second, solved);
    assert!(!format!("{second:?}").contains("hunter-seven"));
    assert!(instance.get("/").is_err(), "nobody has approved it");
    let shown = scratch.ok(&["app", "approve", "--yes"])?;
    assert!(!shown.contains("hunter-seven"), "{shown}");
    assert_eq!(instance.get("/")?, "it runs");
    assert!(is_tidy(&scratch)?);
    Ok(())
}

/// Detects a waiting package that is shown again although it was changed, and
/// one that cannot be discarded without questions about private files.
#[test]
fn a_changed_package_does_not_wait_any_longer() -> TestResult {
    let scratch = empty_site()?;
    let instance = Instance::start(&scratch)?;
    let operator = Operator::new(&scratch)?;
    let package = pages(&scratch, "pages", "1.0.0")?;
    operator.prepare_app(&package, "install")?;
    scratch.ok(&["app", "cancel", "--yes"])?;
    assert_eq!(state(&scratch)?.0, "empty");
    assert!(is_tidy(&scratch)?);

    let plan = operator.prepare_app(&package, "install")?;
    let staged = names(&scratch.path("data/runtime/app/staging"))?;
    let staged = staged.first().ok_or("nothing is staged")?;
    scratch.write(
        &format!("data/runtime/app/staging/{staged}/site/public/index.html"),
        "changed later",
    )?;
    let refused = refusal(preview(&operator).map(drop))?;
    assert!(refused.contains("was changed after"), "{refused}");
    assert_eq!(state(&scratch)?.0, "empty");
    assert!(approve(&operator, &plan).is_err());
    assert!(is_tidy(&scratch)?);
    assert!(instance.get("/").is_err());
    Ok(())
}

/// Detects rights for a plugin that is not the one the operator was shown.
#[test]
fn an_approval_is_for_the_plugins_that_were_shown() -> TestResult {
    let scratch = empty_site()?;
    let instance = Instance::start(&scratch)?;
    let operator = Operator::new(&scratch)?;
    let plugin = |id: &str, version: &str| scratch.build(&Package::new(id, version, &["bops"]));
    scratch.ok(&install_all(&[&plugin("thing", "0.1.0")?]))?;
    let manifest = format!("{}{}", needs("thing", true), needs("extra", false));
    let package = asking(&scratch, &manifest)?;
    let plan = operator.prepare_app(&package, "install")?;
    let is_refused = |plan: &str, id: &str| -> TestResult {
        let refused = refusal(approve(&operator, plan))?;
        assert!(
            refused.contains(id) && refused.contains("changed after"),
            "{refused}"
        );
        assert_eq!(state(&scratch)?.0, "awaiting-approval");
        assert!(!fs::exists(
            scratch.path("data/runtime/app/deployment.toml")
        )?);
        Ok(())
    };

    // Another version of the same plugin, which the manifest accepts as well.
    scratch.ok(&install_over(&plugin("thing", "0.1.1")?))?;
    is_refused(&plan, "thing")?;
    // It is shown under a new name, so the old review cannot approve it.
    let second = preview(&operator)?;
    assert_ne!(second.plan, plan);
    assert!(approve(&operator, &plan).is_err());
    // An optional one that was missing.
    scratch.ok(&install_all(&[&plugin("extra", "0.1.0")?]))?;
    is_refused(&second.plan, "extra")?;
    let third = preview(&operator)?;
    // The other way round.
    operator.remove("extra")?;
    is_refused(&third.plan, "extra")?;
    // One that is refused anyway may be anything.
    scratch.ok(&install_all(&[&plugin("extra", "0.1.0")?]))?;
    let last = preview(&operator)?;
    operator.remove("extra")?;
    operator.ask(Request::ApproveApp {
        plan: last.plan,
        without: vec!["extra".to_owned()],
    })?;
    assert_eq!(instance.get("/")?, "it runs");
    let status = scratch.ok(&["app", "status"])?;
    assert!(status.contains("Plugins: thing\n"), "{status}");
    Ok(())
}

/// Detects a downgrade past the schema of the database, because the older
/// version has no handler that would open it.
#[test]
#[ignore = "needs the example application, built for wasm32-wasip2"]
fn a_version_without_a_handler_needs_the_same_schema() -> TestResult {
    let scratch = empty_site()?;
    let _instance = Instance::start(&scratch)?;
    install_thing(&scratch)?;
    scratch.ok(&install("install", &notes(&scratch, "0.1.0", &[])?))?;
    let mut ann: Visitor = with_content(&scratch)?;
    let before = versions(&scratch)?;
    let older = pages(&scratch, "notes", "0.0.9")?;
    scratch.refused(&install("downgrade", &older), "never reverses a migration")?;
    assert_eq!(versions(&scratch)?, before);
    has_content(&scratch, &mut ann)?;

    // An update may leave the database unused. Both of the versions without a
    // handler have the same schema: none.
    scratch.ok(&install("update", &pages(&scratch, "notes", "0.2.0")?))?;
    scratch.ok(&install("update", &pages(&scratch, "notes", "0.3.0")?))?;
    scratch.ok(&install("downgrade", &pages(&scratch, "notes", "0.2.0")?))?;
    assert_eq!(applied(&scratch)?, 1);
    // It is still there for a version that uses it.
    scratch.ok(&install("downgrade", &notes(&scratch, "0.1.0", &[])?))?;
    has_content(&scratch, &mut ann)
}
