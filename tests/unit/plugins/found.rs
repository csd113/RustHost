use std::{
    cell::Cell,
    fs::{self, File},
    path::{Path, PathBuf},
    time::{Duration, SystemTime},
};

use rusthost_package::Version;

use super::{Answer, Found};
use crate::test_support::TestSite;

type TestResult = Result<(), Box<dyn std::error::Error>>;

/// Write a file that was changed `minutes` ago.
fn write(path: &Path, content: &str, minutes: u64) -> TestResult {
    fs::write(path, content)?;
    let changed = SystemTime::now()
        .checked_sub(Duration::from_secs(minutes * 60))
        .ok_or("no such time")?;
    File::options()
        .write(true)
        .open(path)?
        .set_modified(changed)?;
    Ok(())
}

/// Detects a page that checks every waiting package again and again, and an old
/// answer for a package that was replaced or changed.
#[test]
fn a_package_is_opened_again_only_if_it_changed() -> TestResult {
    let site = TestSite::new()?;
    let file = site.path("thing.rhp");
    let folder = site.path("unpacked");
    fs::create_dir_all(folder.join("bin"))?;
    let program = folder.join("bin").join("program");
    write(&file, "one", 30)?;
    write(&program, "one", 30)?;
    for folder in [folder.join("bin"), folder.clone()] {
        // The time of a folder cannot be set everywhere, so wait instead.
        let changed = folder.metadata()?.modified()?;
        while changed.elapsed()? <= super::SETTLED {
            std::thread::sleep(Duration::from_millis(100));
        }
    }

    let found = Found::default();
    let opened = Cell::new(0);
    let look = |paths: &[&PathBuf]| {
        opened.set(0);
        let open = |_: &Path| -> Answer {
            opened.set(opened.get() + 1);
            Ok((
                "thing".parse().map_err(|_invalid| "no ID")?,
                Version::new(1, 0, 0),
            ))
        };
        let shown = found.look(paths.iter().map(|path| (*path).clone()).collect(), open);
        assert_eq!(shown.len(), paths.len());
        opened.get()
    };
    let both = [&file, &folder];
    assert_eq!((look(&both), look(&both), look(&both)), (2, 0, 0));
    write(&file, "a new size", 30)?;
    assert_eq!((look(&both), look(&both)), (1, 0));
    write(&file, "same size!", 20)?;
    assert_eq!((look(&both), look(&both)), (1, 0));
    write(&program, "two", 20)?;
    assert_eq!((look(&both), look(&both)), (1, 0));
    // It can still be written to without a new time.
    write(&file, "same size!", 0)?;
    assert_eq!((look(&both), look(&both)), (1, 1));
    write(&file, "same size!", 20)?;
    assert_eq!((look(&both), look(&[&folder]), look(&both)), (1, 0, 1));
    Ok(())
}
