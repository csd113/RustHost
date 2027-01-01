use std::{error::Error, io::Write as _};

use super::*;

/// A folder that is removed again.
struct Root(PathBuf);

impl Drop for Root {
    fn drop(&mut self) {
        let _ = crate::plugins::remove_dir(&self.0);
    }
}

fn given(path: &str) -> FileRef {
    FileRef {
        slot: "source".to_owned(),
        path: path.to_owned(),
        media: "text/plain".to_owned(),
    }
}

/// The file itself, its mode and how many names it has.
#[cfg(unix)]
fn identity(path: &Path) -> io::Result<(u64, u32, u64)> {
    use std::os::unix::fs::MetadataExt as _;
    let metadata = fs::metadata(path)?;
    Ok((metadata.ino(), metadata.mode() & 0o7777, metadata.nlink()))
}

/// Detects a file that a plugin can no longer change after passing it on, or
/// that changes for the plugin it was passed to; and an input that is copied
/// although nothing can change it.
#[test]
fn only_stored_inputs_are_shared_between_jobs() -> Result<(), Box<dyn Error>> {
    let name = format!("rusthost-job-files-{}", random_name(6)?);
    let root = Root(std::env::temp_dir().join(name));
    fs::create_dir(&root.0)?;
    let original = root.0.join("original");
    fs::write(&original, "original")?;

    let caller = JobFolder::create(&root.0.join("jobs"), None)?;
    caller.add_inputs(&[Source {
        slot: "source".to_owned(),
        path: original.clone(),
        media: "text/plain".to_owned(),
        is_stored: false,
    }])?;
    let passed = ["in/1", "work/draft", "out/result", "work/sealed", "in/own"];
    for path in passed.iter().skip(1) {
        fs::write(caller.path.join(path), "draft")?;
    }
    #[cfg(unix)]
    make_read_only(&caller.path.join("work/sealed"))?;
    #[cfg(unix)]
    let before: Vec<_> = passed
        .iter()
        .map(|path| identity(&caller.path.join(path)))
        .collect::<Result<_, _>>()?;

    let other = JobFolder::create(&root.0.join("jobs"), None)?;
    let inputs = other.add_inputs(&caller.sources(&passed.map(given))?)?;
    let sizes: Vec<u64> = inputs.iter().map(|input| input.size).collect();
    assert_eq!(sizes, [8, 5, 5, 5, 5]);
    assert_eq!(other.written()?, 0, "inputs are not output");

    #[cfg(unix)]
    for ((path, input), (file, mode, names)) in passed.iter().zip(&inputs).zip(before) {
        let received = identity(&other.path.join(&input.path))?;
        let kept = identity(&caller.path.join(path))?;
        if *path == "in/1" {
            assert_eq!((kept, received), ((file, 0o400, 2), (file, 0o400, 2)));
        } else {
            assert_eq!(kept, (file, mode, names), "{path}");
            assert_ne!(received.0, file, "{path}");
            assert_eq!(received.1, 0o400, "{path}");
        }
    }

    // In place, as a plugin would do it.
    for path in ["work/draft", "out/result", "in/own"] {
        let mut file = fs::OpenOptions::new()
            .append(true)
            .open(caller.path.join(path))?;
        file.write_all(b", changed")?;
    }
    for input in inputs.iter().skip(1) {
        assert_eq!(fs::read(other.path.join(&input.path))?, b"draft");
    }

    // Distinct output paths with a shared basename must not alias on delivery.
    let mut files = Vec::new();
    for slot in ["first", "second"] {
        let folder = other.path.join("out").join(slot);
        fs::create_dir(&folder)?;
        let path = folder.join("result");
        fs::write(&path, slot)?;
        files.push(Output {
            path,
            slot: slot.to_owned(),
            media: "text/plain".to_owned(),
        });
    }
    let delivered = caller.receive(&other, files)?;
    assert_eq!(delivered.len(), 2);
    for file in delivered {
        assert_eq!(fs::read_to_string(caller.path.join(file.path))?, file.slot);
    }
    drop(other);
    assert_eq!(fs::read(caller.path.join("in/1"))?, b"original");
    assert_eq!(fs::read(caller.path.join("work/draft"))?, b"draft, changed");
    #[cfg(unix)]
    {
        let out = caller.path.join("out");
        fs::rename(&out, caller.path.join("previous"))?;
        std::os::unix::fs::symlink(&root.0, out)?;
        assert!(caller.sources(&[given("out/original")]).is_err());
    }
    let folder = caller.path.clone();
    drop(caller);
    assert!(!folder.exists());
    assert_eq!(fs::read(original)?, b"original");
    Ok(())
}
