//! Media Workshop owns its gallery after the host retires a job. Notes has
//! different ownership queries and no reservation for an in-flight upload.

use super::{Instance, Scratch, TestResult, Visitor, approve, stored, wait, with_app};
use rusqlite::Connection;

const APP: &str = "media-workshop";

/// Model the state left at restart, without a native codec or test server.
/// Only the first file belongs to a completed conversion. Its host job is
/// already gone. The second is an abandoned upload and the third an early
/// output whose request never registered the job.
fn interrupted(scratch: &Scratch) -> TestResult {
    let db = Connection::open(scratch.path("data/app-data/media-workshop/database.sqlite"))?;
    for (id, contents) in [('a', "saved"), ('b', "input"), ('c', "early")] {
        let file = format!("f_{id:0>32}");
        scratch.write(
            &format!("data/app-data/media-workshop/files/{file}"),
            contents,
        )?;
        db.execute(
            "INSERT INTO _rusthost_files(id, size, media, created) VALUES (?1, 5, 'image/webp', unixepoch())",
            [&file],
        )?;
    }
    db.execute_batch(
        r#"INSERT INTO conversions(owner, kind, name, bytes, job, outcome, output, details)
           VALUES (1, 'image', 'private.png', 9, 'retired', 'succeeded',
                   'f_0000000000000000000000000000000a', '{"bytes":5,"width":1,"height":1}');
           INSERT INTO conversions(owner, kind, name, bytes, source, created)
           VALUES (1, 'image', 'abandoned.png', 5, 'f_0000000000000000000000000000000b',
                   datetime('now', '-1 hour'));
           INSERT INTO retired_files(file, job) VALUES ('f_0000000000000000000000000000000c', 'unclaimed');
           INSERT INTO _rusthost_jobs(id, name, is_task, scheduled, args, inputs, state, outputs, created)
           VALUES ('reconcile', 'maintain', 1, 1, '{}', '[]', 'queued', '[]', unixepoch());"#,
    )?;
    Ok(())
}

#[test]
#[ignore = "needs Media Workshop built for wasm32-wasip2"]
fn only_the_owner_can_reopen_a_retired_result_after_cleanup() -> TestResult {
    let scratch = with_app("media_workshop", "tests/fixtures/media-workshop/app", "")?;
    // Exercise the compiled gallery in isolation. No native operations or
    // installation privileges are needed to read the saved files.
    let path = "data/site/app.toml";
    let mut manifest: toml::Table = toml::from_str(&scratch.read(path)?)?;
    manifest.remove("plugins").ok_or("missing plugin list")?;
    scratch.write(path, &toml::to_string(&manifest)?)?;
    let mut instance = Instance::start(&scratch)?;
    approve(&scratch)?;
    let mut owner = Visitor::new(&scratch);
    let login = "name=ann&password=correct+horse";
    assert_eq!(owner.post("/account", login)?.status, 200);
    instance.stop()?;
    interrupted(&scratch)?;

    let _instance = Instance::start(&scratch)?;
    wait("cleanup to leave only the saved file", || {
        Ok((stored(&scratch, APP)? == 1).then_some(()))
    })?;
    assert_eq!(owner.post("/session", login)?.status, 200);
    let list = owner.get("/conversions")?.body;
    assert!(list.contains("private.png") && !list.contains("abandoned.png"));
    assert!(!list.contains("retired") && !list.contains("f_000"));
    assert!(owner.get("/conversions/1")?.body.contains("succeeded"));
    assert_eq!(owner.get("/conversions/1/download")?.body, "saved");

    let mut other = Visitor::new(&scratch);
    assert_eq!(
        other
            .post("/account", "name=ben&password=battery+staple")?
            .status,
        200
    );
    assert!(!other.get("/conversions")?.body.contains("private.png"));
    for path in [
        "/conversions/1",
        "/conversions/1/preview",
        "/conversions/1/download",
    ] {
        assert_eq!(other.get(path)?.status, 404, "{path}");
    }
    assert_eq!(other.post("/conversions/1/cancel", "")?.status, 404);
    Ok(())
}
