use super::*;
use crate::{
    Plugin,
    protocol::{Cancel, Identity, PROTOCOL},
};

type TestResult = Result<(), Box<dyn std::error::Error>>;

/// The manifest can be complete by name while the SDK would dispatch the
/// wrong kind of work or silently replace a previously registered handler.
#[test]
fn registration_requires_one_handler_of_the_declared_kind() -> TestResult {
    let manifest = include_str!("../../../../../tests/fixtures/thing/plugin.toml");
    let handler = |_: &crate::Call, value: Value| Ok(value);
    let plugin = || Plugin::from_manifest(manifest).map(|plugin| plugin.job("thing.copy", handler));
    let valid = plugin()?.request("thing.bops", handler);
    valid.check_handlers()?;
    assert!(
        valid
            .request("thing.bops", handler)
            .check_handlers()
            .is_err()
    );
    assert!(
        plugin()?
            .job("thing.bops", handler)
            .check_handlers()
            .is_err()
    );
    Ok(())
}

/// An unread progress burst must leave room for a reply. Shutdown must
/// disconnect any other waiters even if the peer leaves its input open.
#[test]
fn progress_and_shutdown_cannot_strand_nested_calls() -> TestResult {
    let session = Arc::new(Session::new(Hello {
        protocols: vec![PROTOCOL],
        plugin: Identity {
            id: "thing".to_owned(),
            version: "0.1.0".parse()?,
        },
        state_dir: String::new(),
        limits: serde_json::Map::new(),
        settings: serde_json::Map::new(),
        secrets: BTreeMap::new(),
        streams: None,
    }));
    let too_large = crate::sdk::nested::NestedCall::background(&session, "thing.bops")
        .args(&"x".repeat(framing::MAX_FRAME_BYTES))
        .send::<Value>();
    assert!(too_large.is_err_and(|error| error.code == code::LIMIT_EXCEEDED));
    assert!(lock(&session.nested).is_empty());
    let original = session.begin_call(1)?;
    assert!(session.begin_call(1).is_err());
    session.receive(HostMessage::Cancel(Cancel { call: 1 }))?;
    assert!(original.cancelled().load(Ordering::SeqCst));
    drop(original);
    let events = session.register_nested(1)?;
    for stage in ["first", "second", "last"] {
        session.receive(HostMessage::Progress(Progress {
            call: 1,
            stage: stage.to_owned(),
            fraction: None,
        }))?;
    }
    assert!(matches!(events.try_recv(), Ok(NestedEvent::Progress)));
    assert_eq!(
        session.take_progress(1).ok_or("missing progress")?.stage,
        "last"
    );
    let reply = HostMessage::Reply(Reply::new(1, Ok((serde_json::json!({}), Vec::new()))));
    session.receive(reply.clone())?;
    assert!(matches!(events.try_recv(), Ok(NestedEvent::Reply(_))));
    assert!(session.receive(reply).is_err());
    let pending = session.register_nested(2)?;
    session.stop(Duration::ZERO);
    assert!(matches!(
        pending.try_recv(),
        Err(mpsc::TryRecvError::Disconnected)
    ));
    Ok(())
}
