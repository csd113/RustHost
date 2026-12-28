use super::{
    OpenOptions, ReadinessConfig, ReadinessFailure, readiness_status, write_readiness_probe,
};
use std::{fs, io, io::Write as _, path::Path, sync::Arc};

#[test]
fn readiness_requires_only_active_directories() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let mut readiness = ReadinessConfig {
        data_dir: Arc::from(root),
        log_dir: None,
    };
    assert!(readiness_status(true, root, &readiness).is_ok());
    assert!(matches!(
        readiness_status(false, root, &readiness),
        Err(ReadinessFailure::StartupIncomplete)
    ));
    readiness.log_dir = Some(root.join("Cargo.toml").into());
    assert!(matches!(
        readiness_status(true, root, &readiness),
        Err(ReadinessFailure::LogDirUnavailable)
    ));
}

#[test]
fn readiness_probe_never_removes_a_preexisting_file() -> io::Result<()> {
    let probe = std::env::temp_dir().join(format!("rusthost-ready-test-{}", std::process::id()));
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&probe)?;
    file.write_all(b"existing")?;
    drop(file);
    assert!(!write_readiness_probe(&probe));
    assert_eq!(fs::read(&probe)?, b"existing");
    fs::remove_file(&probe)?;
    assert!(write_readiness_probe(&probe));
    assert!(!probe.try_exists()?);
    Ok(())
}
