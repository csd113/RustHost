//! Checked applications: an unpacked folder, or an `.rha` package.

mod build;
mod edits;
mod package;

use std::{
    collections::BTreeMap,
    fs::File,
    io::Read as _,
    path::{Path, PathBuf},
};

use crate::{
    MAX_MANIFEST_BYTES,
    container::{
        ContainerLimits, check_tree, folder_files,
        sums::{SIGNATURE, SUMS, sha256},
    },
    manifest::app::{APP_MANIFEST, AppManifest},
    problem::{Error, Problems},
    schema::Schema,
    target,
    units::format_size,
};

pub use build::{Built, build_app};
pub use edits::{Edits, edits};
pub use package::{AppPackage, EXTENSION};

const ROOT_FILES: [&str; 5] = [APP_MANIFEST, SUMS, SIGNATURE, "README.md", "LICENSE"];
const ROOT_FOLDERS: [&str; 5] = ["public", "handlers", "migrations", "assets", "schemas"];

/// The only folder that visitors can see.
pub const PUBLIC: &str = "public";
/// Private files that a handler can read.
pub const ASSETS: &str = "assets";

/// Largest handler component.
const MAX_MODULE_BYTES: u64 = 256 * 1024 * 1024;
const MAX_MIGRATION_BYTES: u64 = 16 * 1024 * 1024;

/// One file below `migrations/`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Migration {
    pub number: u32,
    /// The file name, such as `0001_init.sql`.
    pub file: String,
    pub sql: String,
    pub sha256: String,
}

/// What is read from an application to check it.
struct Checked {
    manifest: AppManifest,
    settings: Option<Schema>,
    migrations: Vec<Migration>,
    module: Option<Vec<u8>>,
}

/// Reads one file of at most the given size.
type Read<'a> = dyn Fn(&str, u64) -> Result<Vec<u8>, Error> + 'a;

/// Everything of an application that is checked before it may run. The files
/// below `public/` and `assets/` stay where they are.
#[derive(Debug)]
pub struct AppFolder {
    root: PathBuf,
    pub manifest: AppManifest,
    pub settings: Option<Schema>,
    /// In order, numbered from 1 without gaps.
    pub migrations: Vec<Migration>,
    /// The handler component.
    pub module: Option<Vec<u8>>,
    files: BTreeMap<String, u64>,
}

impl AppFolder {
    /// Read and check an unpacked application.
    ///
    /// # Errors
    /// Lists every problem that could be found, or returns an I/O error.
    pub fn open(root: &Path, limits: &ContainerLimits) -> Result<Self, Error> {
        if !std::fs::symlink_metadata(root)?.is_dir() {
            return Err(Problems::one("archive-entry", "folder", "is not a folder").into());
        }
        let files = folder_files(root, limits, is_clutter)?;
        let mut problems = Problems::new();
        if let Err(found) = check_tree(&files) {
            problems.append(found);
        }
        let checked = check(&files, &|name, max| read_file(root, name, max), problems)?;
        Ok(Self {
            root: root.to_owned(),
            manifest: checked.manifest,
            settings: checked.settings,
            migrations: checked.migrations,
            module: checked.module,
            files,
        })
    }

    /// Refuse programs for an operating system, which a package cannot contain.
    ///
    /// # Errors
    /// Lists them, or returns an I/O error.
    pub fn check_programs(&self) -> Result<(), Error> {
        find_programs(&self.files, &|name, max| {
            let mut head = Vec::new();
            File::open(self.root.join(name))?
                .take(max)
                .read_to_end(&mut head)?;
            Ok(head)
        })
    }

    /// The same application after its folder was moved to `root`.
    #[must_use]
    pub fn moved_to(self, root: &Path) -> Self {
        Self {
            root: root.to_owned(),
            ..self
        }
    }

    #[must_use]
    pub const fn file_count(&self) -> usize {
        self.files.len()
    }

    /// Total size of its files.
    #[must_use]
    pub fn size(&self) -> u64 {
        self.files
            .values()
            .fold(0, |sum, size| sum.saturating_add(*size))
    }

    /// The folder whose files visitors can see.
    #[must_use]
    pub fn public_root(&self) -> PathBuf {
        self.root.join(PUBLIC)
    }

    /// Whether nothing differs except files below `public/`.
    #[must_use]
    pub fn has_same_code(&self, other: &Self) -> bool {
        fn private(folder: &AppFolder) -> impl Iterator<Item = (&String, &u64)> {
            let is_public = |name: &str| name.split('/').next() == Some(PUBLIC);
            folder
                .files
                .iter()
                .filter(move |(name, _)| !is_public(name))
        }
        self.manifest == other.manifest
            && self.settings == other.settings
            && self.migrations == other.migrations
            && self.module == other.module
            && private(self).eq(private(other))
    }

    /// Where a private asset is, if there is one with this path.
    #[must_use]
    pub fn asset(&self, path: &str) -> Option<PathBuf> {
        let name = format!("{ASSETS}/{path}");
        // Only listed names are used, so a path cannot leave the folder.
        self.files.contains_key(&name).then(|| self.root.join(name))
    }
}

/// Check everything except the files below `public/` and `assets/`, of which
/// only the names matter. `problems` are the ones that are known already.
fn check(
    files: &BTreeMap<String, u64>,
    read: &Read<'_>,
    mut problems: Problems,
) -> Result<Checked, Error> {
    for name in files.keys().filter(|name| !is_known_place(name)) {
        problems.push_with_fix(
            "content-unexpected",
            name.as_str(),
            "is not part of an application",
            "Files for visitors belong below public/, private ones below assets/",
        );
    }
    if !files.contains_key(APP_MANIFEST) {
        problems.push("file-missing", APP_MANIFEST, "is required");
        return Err(problems.into());
    }
    let manifest = match read_text(read, APP_MANIFEST, MAX_MANIFEST_BYTES)
        .and_then(|text| Ok(AppManifest::parse(&text)?))
    {
        Ok(manifest) => manifest,
        Err(Error::Invalid(found)) => {
            problems.append(found);
            return Err(problems.into());
        }
        Err(error) => return Err(error),
    };
    for page in manifest.public.not_found.iter().chain(
        // The entry page answers every path of a single-page application.
        manifest.public.spa.then_some(&manifest.public.index),
    ) {
        let name = format!("{PUBLIC}/{page}");
        if !files.contains_key(&name) {
            problems.push("file-missing", name, "is named in [public], but is missing");
        }
    }
    let mut read_named = |name: &str, max: u64| -> Result<Option<Vec<u8>>, Error> {
        if !files.contains_key(name) {
            problems.push(
                "file-missing",
                name,
                "is named in the manifest, but is missing",
            );
            return Ok(None);
        }
        match read(name, max) {
            Ok(bytes) => Ok(Some(bytes)),
            Err(Error::Invalid(found)) => {
                problems.append(found);
                Ok(None)
            }
            Err(error) => Err(error),
        }
    };
    let module = match &manifest.module {
        Some(name) => read_named(name, MAX_MODULE_BYTES)?,
        None => None,
    };
    let schema = match &manifest.settings {
        Some(name) => {
            read_named(name, MAX_MANIFEST_BYTES)?.map(|bytes| Schema::parse_settings(name, &bytes))
        }
        None => None,
    };
    let settings = schema.transpose().unwrap_or_else(|found| {
        problems.append(found);
        None
    });
    let migrations = read_migrations(files, read, manifest.schema, &mut problems)?;
    Ok(problems.into_result(Checked {
        manifest,
        settings,
        migrations,
        module,
    })?)
}

fn find_programs(files: &BTreeMap<String, u64>, head: &Read<'_>) -> Result<(), Error> {
    let mut problems = Problems::new();
    for (name, size) in files {
        if target::is_program(&head(name, target::HEADER_BYTES)?, *size) {
            problems.push_with_fix(
                "content-program",
                name.as_str(),
                "is a program for an operating system, which a package cannot contain",
                "Only WebAssembly below handlers/ runs in an application",
            );
        }
    }
    Ok(problems.into_result(())?)
}

/// Files that operating systems leave in folders.
#[must_use]
pub fn is_clutter(name: &str) -> bool {
    let file = name.rsplit('/').next().unwrap_or(name);
    matches!(file, ".DS_Store" | "Thumbs.db" | "desktop.ini") || file.starts_with("._")
}

fn is_known_place(name: &str) -> bool {
    name.split_once('/').map_or_else(
        || ROOT_FILES.contains(&name),
        |(folder, _)| ROOT_FOLDERS.contains(&folder),
    )
}

fn read_file(root: &Path, name: &str, max: u64) -> Result<Vec<u8>, Error> {
    let mut bytes = Vec::new();
    File::open(root.join(name))?
        .take(max.saturating_add(1))
        .read_to_end(&mut bytes)?;
    if u64::try_from(bytes.len()).unwrap_or(u64::MAX) > max {
        return Err(Problems::one(
            "file-too-large",
            name,
            format!("may have at most {}", format_size(max)),
        )
        .into());
    }
    Ok(bytes)
}

fn read_text(read: &Read<'_>, name: &str, max: u64) -> Result<String, Error> {
    String::from_utf8(read(name, max)?)
        .map_err(|_error| Problems::one("file-encoding", name, "must be UTF-8").into())
}

/// The number in a name such as `0001_init.sql`.
fn migration_number(file: &str) -> Option<u32> {
    let (number, name) = file.strip_suffix(".sql")?.split_once('_')?;
    let is_valid =
        number.len() == 4 && number.chars().all(|c| c.is_ascii_digit()) && !name.is_empty();
    is_valid.then(|| number.parse().ok()).flatten()
}

fn read_migrations(
    files: &BTreeMap<String, u64>,
    read: &Read<'_>,
    schema: Option<u32>,
    problems: &mut Problems,
) -> Result<Vec<Migration>, Error> {
    let mut migrations = Vec::new();
    // Sorted by name, and so by number.
    for name in files.keys() {
        let Some(file) = name.strip_prefix("migrations/") else {
            continue;
        };
        let Some(number) = migration_number(file) else {
            problems.push(
                "migration-name",
                name.as_str(),
                "must look like migrations/0001_init.sql",
            );
            continue;
        };
        match read_text(read, name, MAX_MIGRATION_BYTES) {
            Ok(sql) => migrations.push(Migration {
                number,
                file: file.to_owned(),
                sha256: sha256(sql.as_bytes()),
                sql,
            }),
            Err(Error::Invalid(found)) => problems.append(found),
            Err(error) => return Err(error),
        }
    }
    for (expected, migration) in (1..).zip(&migrations) {
        if migration.number != expected {
            problems.push(
                "migration-order",
                format!("migrations/{}", migration.file),
                format!("the number {expected:04} is expected here, without gaps or repeats"),
            );
            return Ok(migrations);
        }
    }
    let highest = u32::try_from(migrations.len()).unwrap_or(u32::MAX);
    match schema {
        Some(schema) if schema != highest => problems.push(
            "migration-schema",
            "database.schema",
            format!("is {schema}, but the highest migration is {highest}"),
        ),
        None if highest > 0 => problems.push_with_fix(
            "migration-schema",
            "database",
            "there are migrations, but the application has no database",
            "Add [database] with provider and schema",
        ),
        _ => {}
    }
    Ok(migrations)
}
