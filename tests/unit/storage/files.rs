use super::publish_new;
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
