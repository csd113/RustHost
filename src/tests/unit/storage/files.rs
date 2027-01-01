use super::{Directory, publish_new};
use crate::test_support::TestSite;

/// Detects a first-run file that replaces the operator's own, and helper files
/// left behind in directories the operator sees.
#[test]
fn defaults_never_replace_a_file_or_leave_helpers() -> std::io::Result<()> {
    let dir = TestSite::new()?;
    let path = dir.path("index.html");
    let staged = format!(".rusthost-new-{}.tmp", std::process::id());
    dir.write(&staged, "left by a crash")?;
    publish_new(&path, b"default")?;
    std::fs::write(&path, "edited")?;
    publish_new(&path, b"default")?;
    assert_eq!(std::fs::read(&path)?, b"edited");
    assert_eq!(std::fs::read_dir(dir.path(""))?.count(), 1);
    Ok(())
}

/// A service can fail while its new record is being staged. Rejecting the
/// change at that point must leave crash recovery pointing at the old version.
#[test]
fn a_late_rejection_keeps_the_previous_record() -> std::io::Result<()> {
    let site = TestSite::new()?;
    let old = site.write("install.toml", "old")?;
    let staged = site.path(".rusthost-persist.tmp");
    let dir = Directory::open(&site.path(""))?;
    let result = dir.write_guarded("install.toml", b"new", || {
        assert_eq!(std::fs::read(&staged)?, b"new");
        assert_eq!(std::fs::read(&old)?, b"old");
        Err::<(), _>(std::io::Error::other("service failed"))
    })?;
    assert!(result.is_err_and(|error| error.to_string() == "service failed"));
    assert_eq!(std::fs::read(old)?, b"old");
    assert!(!staged.try_exists()?);
    Ok(())
}
