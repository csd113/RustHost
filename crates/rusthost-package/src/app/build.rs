//! Packing an unpacked application. The result is not signed: a server never
//! handles a private key.

use std::{
    fs,
    path::{Path, PathBuf},
};

use super::{AppFolder, AppPackage, EXTENSION};
use crate::{
    container::{
        ContainerLimits, Contents, Work,
        stage::Stage,
        sums::{SIGNATURE, SUMS},
        tree::Tree,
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
    let tree = Tree::open(source)?;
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
        .map(|(name, size)| Ok((name.clone(), Input::source(&tree, name, *size)?)))
        .collect::<std::io::Result<_>>()?;
    let bytes = bytes_of_work(&files);
    // Read, written, and checked once more.
    work.expect(bytes.saturating_add(bytes / 2));
    let manifest = &folder.manifest;
    let path = out.join(format!("{}-{}.{EXTENSION}", manifest.id, manifest.version));
    let staged = Stage::new(&path)?;
    write_archive(staged.file()?, files, None, work)?;
    #[cfg(windows)]
    let staged = staged.read_only()?;
    // The installer's own checks decide whether the result is valid.
    let package = AppPackage::check(Contents::archive(staged.file()?, limits)?, work)?;
    let bytes = staged.file()?.metadata()?.len();
    staged.publish(&path)?;
    Ok(Built {
        path,
        bytes,
        package,
    })
}
