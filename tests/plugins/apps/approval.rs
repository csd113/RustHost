//! What an operator approves is what was shown, and an installed package leaves
//! the site only by its removal.

use std::{io::Write as _, process::Stdio};

use rusthost::management::{AppPlan, PrepareRequest, Protected, Request, Response, Wanted};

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
"token":{"type":"string","x-secret":true,"minLength":5,"title":"Token"}}}"#;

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

/// An ungranted optional declaration matters for plugin cycles, but a
/// declined plugin must not delay an independent application approval.
#[test]
fn optional_dependencies_during_installation() -> TestResult {
    let scratch = empty_site()?;
    let package = |id, other| {
        scratch.build(
            &Package::new(id, "0.1.0", &["bops"])
                .needs(other, &["bops"])
                .optional(),
        )
    };
    let left = package("trace-left", "right")?;
    let right = package("right", "trace-left")?;
    let peer = package("peer", "right")?;
    let app = asking(&scratch, &needs("trace-left", false))?;
    let instance = Instance::start(&scratch)?;
    let operator = Operator::new(&scratch)?;
    let plan = operator.prepare_app(&app, "install")?;
    let hold = scratch.write("data/plugins/trace-left/state/hold-start", "")?;
    let starting = scratch.spawn(&install_over(&left))?;
    scratch.wait_for(&["job", "list"], |_| {
        scratch.read("data/plugins/trace-left/state/starts").is_ok()
    })?;
    let conflict = scratch.refused(&install_all(&[&right]), "change in progress");
    // An independent reference to the same absent provider is harmless.
    let independent = scratch.ok(&install_all(&[&peer]));
    let approved = operator.ask(Request::ApproveApp {
        plan,
        without: vec!["plugin:trace-left".to_owned()],
    });
    fs::remove_file(hold)?;
    let finished = starting.wait_with_output()?;
    conflict?;
    independent?;
    approved?;
    assert!(
        finished.status.success(),
        "{}",
        crate::support::printed(&finished)
    );
    assert_eq!(instance.get("/")?, "it runs");
    scratch.refused(&install_all(&[&right]), "may not depend on each other")?;
    // The missing optional provider received no grant. The declaration
    // must still be visible after an unrelated configuration failure.
    let settings = "data/plugins/trace-left/settings.toml";
    let saved = scratch.read(settings)?;
    scratch.write(settings, "invalid = [")?;
    scratch.refused(&["plugin", "restart", "trace-left"], "settings.toml")?;
    scratch.refused(&install_all(&[&right]), "may not depend on each other")?;
    scratch.write(settings, &saved)?;
    scratch.ok(&["plugin", "restart", "trace-left"])?;
    // Neither caller granted right access. Its failure cannot block a
    // replacement removing the old declaration altogether.
    let provider = scratch.build(&Package::new("right", "0.1.1", &["bops"]))?;
    scratch.ok(&install_all(&[&provider]))?;
    scratch.write("data/plugins/right/package/README.md", "changed")?;
    scratch.refused(&["plugin", "restart", "right"], "README.md")?;
    let replacement = scratch.build(&Package::new("peer", "0.1.1", &["bops"]))?;
    scratch.ok(&install_over(&replacement))?;
    Ok(())
}

/// Detects a way to end an installed package without its removal, which would
/// publish its private files without the administrator password.
#[test]
fn only_its_removal_ends_an_installed_package() -> TestResult {
    let scratch = empty_site()?;
    let mut instance = Instance::start(&scratch)?;
    scratch.ok(&install("install", &pages(&scratch, "pages", "1.0.0")?))?;
    let status = scratch.ok(&["app", "status"])?;
    assert!(status.contains("Runtime: Static files"), "{status}");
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
    // Neither a damaged record nor a partial restore can reclassify the
    // installed package as an unpacked site for approval or cancellation.
    let record = "data/runtime/app/deployment.toml";
    let good = scratch.read(record)?;
    for changed in ["damaged", "state = \"active\"", "state = \"requested\""] {
        scratch.write(record, changed)?;
        let publish_files = true;
        assert!(
            operator.ask(Request::CancelApp { publish_files }).is_err(),
            "{changed}"
        );
        assert!(preview(&operator).is_err(), "{changed}");
        is_as_before()?;
        assert_eq!(scratch.read(record)?, changed);
    }
    fs::remove_file(scratch.path(record))?;
    assert!(preview(&operator).is_err());
    is_as_before()?;
    drop(operator);
    instance.stop()?;
    scratch.write(record, "state = \"requested\"")?;
    let instance = Instance::start(&scratch)?;
    let operator = Operator::new(&scratch)?;
    assert!(preview(&operator).is_err());
    assert!(
        operator
            .ask(Request::CancelApp {
                publish_files: true
            })
            .is_err()
    );
    assert!(instance.get("/assets/private.txt").is_err());
    scratch.write(record, &good)?;
    operator.ask(Request::ReloadApp)?;
    assert_eq!(state(&scratch)?, ("active".to_owned(), "1.0.0".to_owned()));
    assert_eq!(instance.get("/")?, "page pages 1.0.0");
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

    let invalid = Request::SetAppSecret {
        name: "token".to_owned(),
        value: Some("zz42".to_owned()),
    };
    let error = refusal(operator.ask(invalid).map(drop))?;
    assert!(
        error.contains("token") && !error.contains("zz42"),
        "{error}"
    );
    assert!(!fs::exists(
        scratch.path("data/app-data/asking/owner.toml")
    )?);
    scratch.ok(&["app", "settings", "--set", "title=hello"])?;
    assert_eq!(preview(&operator)?.problems.len(), 1);
    scratch.write("data/app-data/asking/secrets.toml", "token = \"zz42\"\n")?;
    let retained = preview(&operator)?;
    assert_eq!(retained.problems.len(), 1);
    assert!(!format!("{retained:?}").contains("zz42"));
    let mut secret = scratch.command(&["app", "secret", "token"]);
    let mut secret = secret.stdin(Stdio::piped()).spawn()?;
    let mut input = secret.stdin.take().ok_or("no input")?;
    input.write_all(b"hunter-seven\n")?;
    drop(input);
    assert!(secret.wait()?.success());

    // These settings and secrets belong to a pending installation. They
    // cannot be mistaken for data left behind by a removed application.
    let id = first.id.clone();
    let Response::Authorized { approval } = operator.ask(Request::Authorize {
        action: Protected::DeleteAppData(id.clone()),
        password: "admin".to_owned(),
    })?
    else {
        return Err("no approval".into());
    };
    assert!(
        operator
            .ask(Request::DeleteAppData {
                typed: id.to_string(),
                id,
                approval,
            })
            .is_err()
    );
    assert!(
        matches!(operator.ask(Request::KeptAppData)?, Response::KeptAppData(items) if items.is_empty())
    );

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

/// A readable file with retained values can grow past the read limit when
/// the settings editor adds its comments. Neither check nor save may accept it.
#[test]
fn saved_settings_have_to_fit_with_their_comments() -> TestResult {
    let scratch = empty_site()?;
    let _instance = Instance::start(&scratch)?;
    scratch.ok(&install("install", &pages(&scratch, "pages", "1.0.0")?))?;
    let file = "data/app-data/pages/settings.toml";
    let saved = format!("[settings]\nunused = '{}'\n", "a".repeat(1024 * 1024 - 32));
    scratch.write(file, &saved)?;
    let too_large = "settings.toml would be too large";
    scratch.refused(&["app", "settings", "--check"], too_large)?;
    scratch.refused(&["app", "settings", "--reset", "another"], too_large)?;
    assert_eq!(scratch.read(file)?, saved);
    scratch.ok(&["app", "settings", "--reset-all"])?;
    scratch.ok(&["app", "settings", "--check"])?;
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

    for request in [Request::PreviewApp, Request::AppSettings] {
        let plan = operator.prepare_app(&package, "install")?;
        let staged = names(&scratch.path("data/runtime/app/staging"))?;
        let staged = staged.first().ok_or("nothing is staged")?;
        scratch.write(
            &format!("data/runtime/app/staging/{staged}/site/public/index.html"),
            "changed later",
        )?;
        let refused = refusal(operator.ask(request).map(drop))?;
        assert!(refused.contains("was changed after"), "{refused}");
        assert_eq!(state(&scratch)?.0, "empty");
        assert!(approve(&operator, &plan).is_err());
        assert!(is_tidy(&scratch)?);
    }
    assert!(instance.get("/").is_err());
    Ok(())
}

/// A plugin ID can also be the name of a host capability. Declining one
/// must not grant or revoke the other, including at the next review.
#[test]
fn optional_plugin_and_capability_have_separate_grants() -> TestResult {
    let scratch = empty_site()?;
    let _instance = Instance::start(&scratch)?;
    let operator = Operator::new(&scratch)?;
    let plugin = scratch.build(&Package::new("files", "0.1.0", &["bops"]))?;
    scratch.ok(&install_all(&[&plugin]))?;
    let manifest = format!(
        "[[capabilities]]\nname = \"files\"\nrequired = false\nreason = \"Keep files\"\n{}",
        needs("files", false)
    );
    let package = asking(&scratch, &manifest)?;
    scratch.ok(&[
        "app",
        "install",
        &package,
        "--without",
        "capability:files",
        "--yes",
    ])?;
    let check = |capability: bool, plugin: bool| -> TestResult {
        let status = scratch.ok(&["app", "status"])?;
        assert_eq!(status.contains("Approved: files\n"), capability, "{status}");
        assert_eq!(status.contains("Plugins: files\n"), plugin, "{status}");
        let declined: Vec<_> = preview(&operator)?.declined().collect();
        assert_eq!(
            declined.iter().any(|s| s == "capability:files"),
            !capability
        );
        assert_eq!(declined.iter().any(|s| s == "plugin:files"), !plugin);
        Ok(())
    };
    check(false, true)?;
    scratch.ok(&["app", "approve", "--without", "plugin:files", "--yes"])?;
    check(true, false)?;
    scratch.ok(&["app", "approve", "--without", "files", "--yes"])?;
    check(false, false)?;
    scratch.refused(
        &["app", "approve", "--with", "files", "--yes"],
        "Choose --with capability:files or --with plugin:files separately",
    )?;
    check(false, false)?;
    scratch.ok(&["app", "approve", "--with", "plugin:files", "--yes"])?;
    check(false, true)?;
    // The plugin works on its own, but the application grant no longer fits.
    let newer = scratch.build(&Package::new("files", "0.2.0", &["bops"]))?;
    scratch.ok(&install_over(&newer))?;
    let status = scratch.json(&["app", "status"])?;
    assert_eq!(
        status
            .pointer("/data/state")
            .and_then(serde_json::Value::as_str),
        Some("active")
    );
    assert!(
        status
            .pointer("/data/app/plugin_checks/files/problem")
            .is_some_and(serde_json::Value::is_string),
        "{status}"
    );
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
    let extra =
        scratch.build(&Package::new("extra", "0.1.0", &["bops"]).needs("leaf", &["bops"]))?;
    scratch.ok(&install_all(&[&extra, &plugin("leaf", "0.1.0")?]))?;
    is_refused(&second.plan, "extra")?;
    // Re-enabling the plugin or one of its requirements must not let
    // a review showing it as unavailable silently add a grant.
    for id in ["extra", "leaf"] {
        scratch.ok(&["plugin", "disable", id, "--yes"])?;
        let disabled = preview(&operator)?;
        scratch.ok(&["plugin", "enable", id])?;
        is_refused(&disabled.plan, "extra")?;
    }
    // The other way round.
    let enabled = preview(&operator)?;
    operator.remove("extra")?;
    is_refused(&enabled.plan, "extra")?;
    // One that is refused anyway may be anything.
    scratch.ok(&install_all(&[&extra]))?;
    let last = preview(&operator)?;
    operator.remove("extra")?;
    // The reverse race also requires a new review. This replacement removes
    // an operation the application is just about to require.
    let changed = scratch.build(&Package::new("thing", "0.1.2", &["work"]))?;
    let Response::Plan(stale) = operator.ask(Request::Prepare(PrepareRequest {
        wanted: vec![Wanted::File((&changed).into())],
        ..PrepareRequest::default()
    }))?
    else {
        return Err("no plugin plan".into());
    };
    operator.ask(Request::ApproveApp {
        plan: last.plan,
        without: vec!["extra".to_owned()],
    })?;
    let refused = refusal(operator.commit(&stale).map(drop))?;
    assert!(refused.contains("application changed"), "{refused}");
    assert_eq!(instance.get("/")?, "it runs");
    let status = scratch.ok(&["app", "status"])?;
    assert!(status.contains("Plugins: thing\n"), "{status}");

    // Keeping the version range does not help when an operation disappears.
    let warning = scratch.refused(
        &[
            "plugin",
            "install",
            &changed,
            "--trust-unverified",
            "--reuse-data",
        ],
        "Application asking will be unavailable",
    )?;
    assert!(warning.contains("thing.bops"), "{warning}");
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
    has_content(&scratch, &mut ann)?;

    // A fresh installation must be compatible with data left by removal,
    // even if it would never open the database.
    let operator = Operator::new(&scratch)?;
    let action = Protected::RemoveApp("notes".parse()?);
    let Response::Authorized { approval } = operator.ask(Request::Authorize {
        action,
        password: "admin".to_owned(),
    })?
    else {
        return Err("no approval".into());
    };
    operator.ask(Request::RemoveApp {
        id: "notes".parse()?,
        approval,
    })?;
    let owner = "data/app-data/notes/owner.toml";
    let saved = scratch.read(owner)?;
    scratch.refused(&install("install", &older), "already includes migration")?;
    assert_eq!(scratch.read(owner)?, saved);
    assert_eq!(applied(&scratch)?, 1);
    scratch.ok(&install("install", &notes(&scratch, "0.1.0", &[])?))?;
    super::lifecycle::signs_in_again(&scratch)
}

/// The guest requests this asset after startup. A stored path must not
/// bypass the package check, even before the next explicit reload.
fn check_private_asset(scratch: &Scratch, visitor: &mut Visitor) -> TestResult {
    let file = "data/site/assets/page.html";
    let original = scratch.read(file)?;
    assert_eq!(visitor.get("/")?.status, 200);
    scratch.write(file, "substituted page")?;
    let response = visitor.get("/")?;
    assert_ne!(response.status, 200);
    assert!(!response.body.contains("substituted page"));
    scratch.write(file, &original)?;
    assert_eq!(visitor.get("/")?.status, 200);
    Ok(())
}

/// A valid signed install must not lend its identity to a different live
/// folder. Staging checks alone cannot catch edits after activation.
#[test]
#[ignore = "needs both applications, built for wasm32-wasip2"]
fn installed_code_remains_bound_to_the_reviewed_package() -> TestResult {
    let scratch = empty_site()?;
    let package = notes(&scratch, "0.1.0", &[])?;
    let publisher = scratch.key("publisher.key")?;
    crate::support::sign(&package, &publisher)?;
    let mut instance = Instance::start(&scratch)?;
    scratch.ok(&[
        "app",
        "install",
        &package,
        "--trust-key",
        &publisher.public,
        "--yes",
    ])?;
    let mut visitor = Visitor::new(&scratch);
    let mut operator = Operator::new(&scratch)?;
    check_private_asset(&scratch, &mut visitor)?;
    scratch.write("data/site/public/style.css", "local style")?;
    operator.ask(Request::ReloadApp)?;
    assert_eq!(instance.get("/style.css")?, "local style");
    let manifest = scratch.read("data/site/app.toml")?;
    let changed = manifest.replace("schema = 1", "schema = 2");
    let module = fs::read(super::test_app("probe")?)?;
    let site = |name: &str| scratch.path(&format!("data/site/{name}"));
    let original = fs::read(site("handlers/app.wasm"))?;
    let sums = scratch.read("data/site/package.sums")?;
    let sha = rusthost_package::container::sums::sha256;
    let other = sums.replace(&sha(&original), &sha(&module));
    assert_ne!(sums, other);
    let tests = [
        ("handlers/app.wasm", module),
        ("migrations/0001_init.sql", b"SELECT 1;".to_vec()),
        ("assets/page.html", b"substituted page".to_vec()),
        (
            "app.toml",
            manifest
                .replace("id = \"notes\"", "id = \"other\"")
                .into_bytes(),
        ),
        ("app.toml", manifest.replace("0.1.0", "0.1.1").into_bytes()),
        ("app.toml", changed.into_bytes()),
        ("package.sums", other.into_bytes()),
        ("package.sums.minisig", b"unverified".to_vec()),
    ];
    for (name, replacement) in tests {
        let pending = preview(&operator)?;
        let path = site(name);
        let before = fs::read(&path)?;
        let migration = site("migrations/0002_added.sql");
        let adds_sql = replacement != before && replacement.windows(10).any(|s| s == b"schema = 2");
        if adds_sql {
            fs::write(&migration, "CREATE TABLE unreviewed (id INTEGER);")?;
        }
        fs::write(&path, &replacement)?;
        assert!(approve(&operator, &pending.plan).is_err(), "{name}");
        assert!(operator.ask(Request::ReloadApp).is_err(), "{name}");
        drop(operator);
        instance.stop()?;
        instance = Instance::start(&scratch)?;
        operator = Operator::new(&scratch)?;
        scratch.wait_for_text(&["app", "status"], "Problem")?;
        assert!(preview(&operator).is_err(), "{name}");
        assert!(
            operator
                .ask(Request::CancelApp {
                    publish_files: true
                })
                .is_err()
        );
        assert_eq!(applied(&scratch)?, 1);
        for url in ["/", "/app.toml", "/handlers/app.wasm", "/style.css"] {
            assert_eq!(visitor.get(url)?.status, 503, "{url}");
        }
        assert_eq!(fs::read(&path)?, replacement);
        fs::write(&path, before)?;
        if adds_sql {
            fs::remove_file(migration)?;
        }
        operator.ask(Request::ReloadApp)?;
        assert_eq!(instance.get("/style.css")?, "local style");
    }
    let reviewed = preview(&operator)?;
    let installed = reviewed.installed.ok_or("missing reviewed package")?;
    assert_eq!(installed.publisher, Some(publisher.public.parse()?));
    assert_eq!(installed.digest, sha(sums.as_bytes()));
    approve(&operator, &reviewed.plan)?;
    assert_eq!(applied(&scratch)?, 1);
    assert_eq!(instance.get("/style.css")?, "local style");

    // Resuming the very same signed bytes needs only the deployment record.
    // Admitting a new signed build still needs the revocation state.
    drop(operator);
    instance.stop()?;
    let update = notes(&scratch, "0.1.1", &[])?;
    crate::support::sign(&update, &publisher)?;
    check_signed_replacement(&scratch, &package, &update)
}

fn check_signed_replacement(scratch: &Scratch, package: &str, update: &str) -> TestResult {
    scratch.write("data/runtime/plugins/sources.toml", "damaged")?;
    let mut instance = Instance::start(scratch)?;
    scratch.wait_for_text(&["app", "status"], "active")?;
    assert_eq!(instance.get("/style.css")?, "local style");
    scratch.refused(&install("update", update), "sources.toml")?;
    assert_eq!(instance.get("/style.css")?, "local style");
    instance.stop()?;

    // After repairing the source state, this publisher may replace the
    // restored package in either direction, preserving the operator's edit.
    fs::remove_file(scratch.path("data/runtime/plugins/sources.toml"))?;
    let instance = Instance::start(scratch)?;
    scratch.ok(&install("update", update))?;
    assert_eq!(
        versions(scratch)?,
        ("0.1.1".to_owned(), "0.1.1".to_owned(), 1)
    );
    let aside = names(&scratch.path("data/runtime/app/removed"))?;
    let aside = aside.first().ok_or("missing saved public edit")?;
    let kept = format!("data/runtime/app/removed/{aside}/public/style.css");
    assert_eq!(scratch.read(&kept)?, "local style");
    scratch.ok(&install("downgrade", package))?;
    assert_eq!(
        versions(scratch)?,
        ("0.1.0".to_owned(), "0.1.0".to_owned(), 1)
    );
    assert_eq!(scratch.read(&kept)?, "local style");
    assert_ne!(instance.get("/style.css")?, "local style");
    assert_eq!(Visitor::new(scratch).get("/")?.status, 200);
    Ok(())
}

/// A plan must not authorize previously undisclosed retained data. The
/// ordinary reinstall test leaves owner.toml intact throughout the review.
#[test]
fn a_waiting_package_cannot_adopt_unverified_data() -> TestResult {
    const OWNER: &str = "data/app-data/asking/owner.toml";
    const TITLE: &str = "data/app-data/asking/settings.toml";
    const VALID: &str = "id = \"asking\"\nversion = \"1.0.0\"\n";
    let scratch = empty_site()?;
    let instance = Instance::start(&scratch)?;
    let operator = Operator::new(&scratch)?;
    scratch.write("asking/schemas/settings.json", SCHEMA)?;
    let package = asking(&scratch, "settings = \"schemas/settings.json\"\n")?;
    let plan = operator.prepare_app(&package, "install")?;
    assert!(!preview(&operator)?.keeps_data);
    // A different installation turns up after the preview.
    scratch.write(OWNER, VALID)?;
    scratch.write(TITLE, "[settings]\ntitle = \"retained\"\n")?;
    let settings = scratch.read(TITLE)?;
    let secret = "data/app-data/asking/secrets.toml";
    scratch.write(secret, "token = \"stored\"\n")?;
    let protected = scratch.read(secret)?;
    let marker = "data/app-data/asking/files/keep";
    scratch.write(marker, "saved")?;
    assert!(operator.ask(Request::AppSettings).is_err());
    assert!(approve(&operator, &plan).is_err());
    let other = scratch.key("other.key")?;
    let signed = format!("{VALID}publisher = \"{}\"\n", other.public);
    let wrong = VALID.replace("asking", "another");
    for owner in [None, Some("damaged"), Some(&wrong), Some(&signed)] {
        if let Some(text) = owner {
            scratch.write(OWNER, text)?;
        } else {
            fs::remove_file(scratch.path(OWNER))?;
        }
        assert!(operator.prepare_app(&package, "install").is_err());
        assert!(operator.ask(Request::AppSettings).is_err());
        assert_eq!(
            fs::read_to_string(scratch.path(OWNER)).ok().as_deref(),
            owner
        );
        assert_eq!(scratch.read(TITLE)?, settings);
        assert_eq!(scratch.read(secret)?, protected);
    }
    fs::remove_file(scratch.path(OWNER))?;
    fs::create_dir(scratch.path(OWNER))?;
    assert!(operator.prepare_app(&package, "install").is_err());
    fs::remove_dir(scratch.path(OWNER))?;
    scratch.write(OWNER, VALID)?;
    let plan = operator.prepare_app(&package, "install")?;
    let shown = preview(&operator)?;
    assert!(shown.keeps_data);
    assert!(
        shown
            .package
            .ok_or("no package")?
            .warnings
            .iter()
            .any(|w| w.contains("earlier installation"))
    );
    scratch.write(OWNER, &signed)?;
    assert!(operator.ask(Request::AppSettings).is_err());
    assert!(
        operator
            .ask(Request::SetAppSecret {
                name: "token".into(),
                value: None
            })
            .is_err()
    );
    assert!(approve(&operator, &plan).is_err());
    assert_eq!(scratch.read(OWNER)?, signed);
    assert_eq!(scratch.read(TITLE)?, settings);
    assert_eq!(scratch.read(secret)?, protected);
    scratch.write(OWNER, VALID)?;
    let plan = operator.prepare_app(&package, "install")?;
    approve(&operator, &plan)?;
    assert_eq!(instance.get("/")?, "it runs");
    assert_eq!(scratch.read(marker)?, "saved");
    Ok(())
}

/// A malformed key must never compare equal to an unsigned installation,
/// or be treated as absent when the dependency is signed.
#[test]
fn a_malformed_publisher_never_means_unsigned() -> TestResult {
    let scratch = empty_site()?;
    let _instance = Instance::start(&scratch)?;
    install_thing(&scratch)?;
    let manifest = format!(
        "{}\n{}publisher = \"wrong\"\n",
        super::MINIMAL,
        needs("thing", true)
    );
    scratch.write("data/site/app.toml", &manifest)?;
    let command = ["app", "approve", "--yes"];
    scratch.refused(&command, "public key")?;
    let key = scratch.key("fixture.key")?;
    scratch.ok(&["plugin", "remove", "thing", "--yes"])?;
    let signed = scratch.build(&Package::new("thing", "0.1.1", &["bops"]))?;
    crate::support::sign(&signed, &key)?;
    scratch.ok(&[
        "plugin",
        "install",
        &signed,
        "--trust-key",
        &key.public,
        "--yes",
        "--reuse-data",
    ])?;
    scratch.refused(&command, "public key")?;
    scratch.write(
        "data/site/app.toml",
        &manifest.replace("wrong", &key.public),
    )?;
    scratch.ok(&command)?;
    Ok(())
}
