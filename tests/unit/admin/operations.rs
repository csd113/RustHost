use serde_json::{Value, json};

use super::{About, Lane, Operations};
use crate::{
    admin::{actions::Action, watch::Topic},
    plugins::failure::{CONFLICT, code},
};

type TestResult = Result<(), Box<dyn std::error::Error>>;

fn rerun(job: u64) -> About {
    About::new("Running again", Lane::Job).of(&format!("job {job}"))
}

/// Detects long jobs that keep the operator from looking and from stopping them,
/// and a second click that runs a job twice.
#[test]
fn long_jobs_leave_room_to_look_and_to_stop() -> TestResult {
    let operations = Operations::default();
    let error = |about| operations.start(about).err().map(|error| error.code);
    let first = operations.start(rerun(1)).map_err(|error| error.message)?;
    assert_eq!(error(rerun(1)).as_deref(), Some(CONFLICT));
    for job in 2..=8 {
        assert_eq!(error(rerun(job)), None);
    }
    assert_eq!(error(rerun(9)).as_deref(), Some(code::LIMIT_EXCEEDED));
    for lane in [Lane::Control, Lane::Read, Lane::Change] {
        assert_eq!(error(About::new("Something", lane)), None, "{lane:?}");
    }
    first.finish(Ok(Value::Null));
    assert_eq!(error(rerun(1)), None);
    Ok(())
}

/// Detects reads that push out the result of an installation, which the page
/// asks for after a lost connection or a reload.
#[test]
fn reads_do_not_push_out_the_end_of_a_change() -> TestResult {
    let operations = Operations::default();
    let change = operations
        .start(About::new("Installing", Lane::Change))
        .map_err(|error| error.message)?;
    change.finish(Ok(json!("installed")));
    let mut last = change.id;
    for _ in 0..100 {
        let read = operations
            .start(About::new("Loading", Lane::Read))
            .map_err(|error| error.message)?;
        read.finish(Ok(Value::Null));
        last = read.id;
    }
    let found = operations.find(change.id).map_err(|error| error.message)?;
    assert_eq!(found.result(), Some(json!("installed")));
    assert!(operations.find(last).is_ok());
    // Reads themselves are not kept without limit.
    assert!(operations.find(change.id.saturating_add(1)).is_err());
    let lasting: Vec<u64> = operations.lasting().iter().map(|state| state.id).collect();
    assert_eq!(lasting, [change.id]);
    Ok(())
}

/// Detects a look or a check that makes every reading late, and a change that
/// does not make those late that it concerns.
#[test]
fn only_changes_make_readings_late() -> TestResult {
    for (action, lane, topics) in [
        (
            json!({ "type": "usage", "data": "thing" }),
            Lane::Read,
            &[][..],
        ),
        (json!({ "type": "available" }), Lane::Read, &[]),
        (
            json!({ "type": "change-settings", "data": { "id": "thing", "changes": [], "check_only": true } }),
            Lane::Change,
            &[],
        ),
        (
            json!({ "type": "monitor", "data": { "id": "thing", "enabled": true } }),
            Lane::Change,
            &[Topic::Plugins],
        ),
        (
            json!({ "type": "enable", "data": "thing" }),
            Lane::Change,
            &[Topic::Plugins, Topic::App, Topic::Tor],
        ),
        (
            json!({ "type": "cancel-job", "data": 1 }),
            Lane::Control,
            &[Topic::Jobs],
        ),
        (
            json!({ "type": "retry-job", "data": 1 }),
            Lane::Job,
            &[Topic::Jobs],
        ),
    ] {
        let action: Action = serde_json::from_value(action)?;
        let (about, affected) = action.about();
        assert_eq!(about.lane, lane, "{}", about.title);
        assert!(affected == topics, "{}", about.title);
    }
    Ok(())
}
