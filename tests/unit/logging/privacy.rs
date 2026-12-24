use super::{AccessRecord, Level, LevelFilter, Log as _, Logger, Metadata};

#[test]
fn access_record_has_only_response_metadata_and_time() {
    let entry = AccessRecord {
        status: 404,
        bytes_sent: Some(12),
    }
    .to_string();
    assert!(entry.starts_with("- - - ["));
    assert!(entry.ends_with(r#"] "-" 404 12 "-" "-""#));
}

#[test]
fn dependency_messages_cannot_reach_log_sinks_even_at_trace_level() {
    let logger = Logger {
        max_level: LevelFilter::Trace,
        file: None,
    };
    for target in [
        "arti_client",
        "tor_proto",
        "hyper",
        "rustls",
        "rusthost_external",
    ] {
        let metadata = Metadata::builder()
            .level(Level::Error)
            .target(target)
            .build();
        assert!(!logger.enabled(&metadata), "{target}");
    }
    let metadata = Metadata::builder()
        .level(Level::Trace)
        .target("rusthost::test")
        .build();
    assert!(logger.enabled(&metadata));
}
