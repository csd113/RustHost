//! Packing an unpacked application. The result is not signed: a server never
//! handles a private key.

use std::{
    fs, io,
    path::{Path, PathBuf},
};

use super::{AppFolder, AppPackage, EXTENSION};
use crate::{
    container::{
        ContainerLimits, Contents, Work,
        sums::{SIGNATURE, SUMS},
        writer::{Input, bytes_of_work, write_archive},
    },
    problem::{Error, Problems},
};

/// A finished package.
pub struct Built {
    pub path: PathBuf,
    /// Size of the file.
    pub bytes: u64,
    pub package: AppPackage,
}

/// Deleted unless it was published.
struct Unfinished(PathBuf);

impl Drop for Unfinished {
    fn drop(&mut self) {
        // It has another name when everything went well.
        drop(fs::remove_file(&self.0));
    }
}

/// Check the application in `source` and pack it into the folder `out`.
///
/// The file is named `<id>-<version>.rha`. One of that name is replaced only by
/// a complete one. Nothing is compiled, and nothing outside `source` is read.
///
/// # Errors
/// Lists everything that would stop the package from being installed.
pub fn build_app(
    source: &Path,
    out: &Path,
    limits: &ContainerLimits,
    work: &mut Work<'_>,
) -> Result<Built, Error> {
    let folder = AppFolder::open(source, limits)?;
    folder.check_programs()?;
    fs::create_dir_all(out)?;
    if out.canonicalize()?.starts_with(source.canonicalize()?) {
        return Err(Problems::one(
            "build-output",
            out.display().to_string(),
            "is inside the application; choose another folder for the package",
        )
        .into());
    }
    let files = folder
        .files
        .iter()
        // Both are made for the package, and may be left of an earlier one.
        .filter(|(name, _)| !matches!(name.as_str(), SUMS | SIGNATURE))
        .map(|(name, size)| {
            let path = source.join(name);
            (name.clone(), Input::File { path, size: *size })
        })
        .collect();
    let bytes = bytes_of_work(&files);
    // Read, written, and checked once more.
    work.expect(bytes.saturating_add(bytes / 2));
    let manifest = &folder.manifest;
    let path = out.join(format!("{}-{}.{EXTENSION}", manifest.id, manifest.version));
    let staged = Unfinished(out.join(format!(
        ".{}-{}.{}.tmp",
        manifest.id,
        manifest.version,
        std::process::id()
    )));
    // A crash may have left one: process IDs are used again.
    match fs::remove_file(&staged.0) {
        Err(error) if error.kind() != io::ErrorKind::NotFound => return Err(error.into()),
        _ => {}
    }
    let file = fs::File::create_new(&staged.0)?;
    write_archive(file, files, None, work)?;
    // The installer's own checks decide whether the result is valid.
    let package = AppPackage::check(Contents::open(&staged.0, limits)?, work)?;
    let bytes = fs::metadata(&staged.0)?.len();
    fs::rename(&staged.0, &path)?;
    Ok(Built {
        path,
        bytes,
        package,
    })
}
