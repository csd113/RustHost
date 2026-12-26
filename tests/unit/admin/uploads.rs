use std::{fs, path::PathBuf, sync::Arc};

use tokio::time::sleep;

use super::{CLEANING, MAX_AGE, MAX_KEPT, Uploads};
use crate::test_support::TestSite;

type TestResult = Result<(), Box<dyn std::error::Error>>;

/// A complete upload, without a browser. Returns its name and its file.
fn add(uploads: &Uploads) -> Result<(String, PathBuf), Box<dyn std::error::Error>> {
    let receipt = uploads.expect().map_err(|error| error.message)?;
    let path = receipt.path();
    fs::create_dir_all(&uploads.folder)?;
    fs::write(&path, "a package")?;
    receipt.complete();
    Ok((receipt.id.clone(), path))
}

/// Detects packages that stay on the disk until the next upload or restart, and
/// a cleaning that takes a file which is being read or that is not an upload.
#[tokio::test(start_paused = true)]
async fn old_files_are_deleted_unless_somebody_reads_them() -> TestResult {
    let site = TestSite::new()?;
    let uploads = Arc::new(Uploads::new(site.data_dir()));
    let (_, old) = add(&uploads)?;
    let (id, read) = add(&uploads)?;
    let other = uploads.folder.join("notes.txt");
    fs::write(&other, "not an upload")?;
    let lease = uploads.open(&id).map_err(|error| error.message)?;
    let cleaning = Arc::clone(&uploads);
    let cleaner = tokio::spawn(async move { cleaning.keep_clean().await });

    sleep(MAX_AGE.saturating_sub(CLEANING)).await;
    assert!(old.exists());
    sleep(CLEANING * 3).await;
    assert!(!old.exists() && read.exists() && other.exists());
    assert!(uploads.open(&id).is_err(), "it is too old to begin with it");
    drop(lease);
    sleep(CLEANING * 2).await;
    assert!(!read.exists() && other.exists());
    cleaner.abort();
    Ok(())
}

/// Detects a package that is deleted while its review can still be changed, or
/// that stays after the last plan is gone.
#[tokio::test]
async fn a_file_goes_with_its_last_plan() -> TestResult {
    let site = TestSite::new()?;
    let uploads = Uploads::new(site.data_dir());
    let (id, path) = add(&uploads)?;
    for plan in ["first", "second"] {
        let file = uploads.open(&id).map_err(|error| error.message)?;
        file.keep_for(plan);
    }
    uploads.forget_plan("first").await;
    uploads.forget_plan("of a catalogue").await;
    assert!(path.exists());
    #[cfg(unix)]
    {
        // Changing uploads to an alias after the review must not delete
        // another file with that name, nor give up on the original upload.
        let saved = uploads.folder.with_extension("saved");
        fs::rename(&uploads.folder, &saved)?;
        let public = site.path("");
        let marker = public.join(path.file_name().ok_or("no upload name")?);
        fs::write(&marker, "outside the upload folder")?;
        std::os::unix::fs::symlink(public, &uploads.folder)?;
        uploads.forget_plan("second").await;
        assert_eq!(fs::read(&marker)?, b"outside the upload folder");
        fs::remove_file(&uploads.folder)?;
        fs::rename(&saved, &uploads.folder)?;
    }
    uploads.forget_plan("second").await;
    assert!(!path.exists() && uploads.open(&id).is_err());
    Ok(())
}

/// Detects a folder that grows without limit, room made by deleting a file in
/// use, and a file that is forgotten because it could not be deleted once.
#[tokio::test]
async fn there_is_room_for_a_few_files_only() -> TestResult {
    let site = TestSite::new()?;
    let uploads = Uploads::new(site.data_dir());
    let mut files = Vec::new();
    for _ in 0..MAX_KEPT {
        files.push(add(&uploads)?);
    }
    let leases = files.iter().map(|(id, _)| uploads.open(id));
    let leases: Vec<_> = leases
        .collect::<Result<_, _>>()
        .map_err(|error| error.message)?;
    assert!(uploads.make_room().await.is_err());
    assert!(files.iter().all(|(_, path)| path.exists()));

    // A folder cannot be deleted as a file.
    let (_, oldest) = files.first().ok_or("no file")?;
    fs::remove_file(oldest)?;
    fs::create_dir(oldest)?;
    drop(leases);
    assert!(uploads.make_room().await.is_err());
    uploads.make_room().await.map_err(|error| error.message)?;
    fs::remove_dir(oldest)?;
    fs::write(oldest, "a package")?;
    uploads.clean().await;
    assert!(!oldest.exists());
    assert_eq!(files.iter().filter(|(_, path)| path.exists()).count(), 2);
    Ok(())
}
