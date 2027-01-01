//! The private folder of one job: `in/`, `out/` and `work/`.

use std::{
    collections::BTreeMap,
    fs, io,
    path::{Component, Path, PathBuf},
};

use rusthost_package::manifest::Slot;
use rusthost_plugin::protocol::{FileRef, JobInput};
use tokio_util::task::task_tracker::TaskTrackerToken;

use crate::platform::storage::{files, private_dir::restrict_to_owner};
use crate::plugins::{
    endpoint::random_name,
    failure::{CallError, Result, code, failed, refuse},
    installation::store::retire_folder,
};

const IN: &str = "in";
const OUT: &str = "out";
const WORK: &str = "work";
/// The mode of every input: nobody writes to it, not even its owner.
#[cfg(unix)]
const READ_ONLY: u32 = 0o400;

/// Deleted when dropped.
pub struct JobFolder {
    pub id: String,
    pub path: PathBuf,
    cleanup: Option<TaskTrackerToken>,
}

/// A file to hand to a job.
pub struct Source {
    pub slot: String,
    pub path: PathBuf,
    pub media: String,
    /// An input that `RustHost` stored for another job. Nothing writes to it
    /// any more, so it may be linked. Everything else is copied: the operator's
    /// files, and what a plugin wrote and may still change.
    pub is_stored: bool,
}

/// A checked output file.
pub struct Output {
    pub slot: String,
    pub path: PathBuf,
    pub media: String,
}

impl Output {
    pub fn name(&self) -> String {
        self.path.file_name().map_or_else(
            || "output".to_owned(),
            |name| name.to_string_lossy().into_owned(),
        )
    }
}

impl JobFolder {
    pub fn create(root: &Path, cleanup: Option<TaskTrackerToken>) -> io::Result<Self> {
        let id = format!("j_{}", random_name(6)?);
        let path = root.join(&id);
        files::create_dir_all(root)?;
        fs::create_dir(&path)?;
        let folder = Self { id, path, cleanup };
        restrict_to_owner(&folder.path)?;
        for name in [IN, OUT, WORK] {
            fs::create_dir(folder.path.join(name))?;
        }
        Ok(folder)
    }

    pub fn add_inputs(&self, sources: &[Source]) -> io::Result<Vec<JobInput>> {
        sources
            .iter()
            .enumerate()
            .map(|(index, source)| {
                // The plugin does not learn the original name.
                let relative = format!("{IN}/{}", index.saturating_add(1));
                let target = self.path.join(&relative);
                if !(source.is_stored && link(&source.path, &target)) {
                    fs::copy(&source.path, &target)?;
                    // Only ever the mode of the copy.
                    #[cfg(unix)]
                    make_read_only(&target)?;
                }
                Ok(JobInput {
                    slot: source.slot.clone(),
                    path: relative,
                    media: source.media.clone(),
                    size: fs::metadata(&target)?.len(),
                })
            })
            .collect()
    }

    /// Bytes the plugin has written so far.
    pub fn written(&self) -> io::Result<u64> {
        Ok(folder_size(&self.path.join(OUT))?.saturating_add(folder_size(&self.path.join(WORK))?))
    }

    /// Resolve a path that a plugin named. It must be a regular file in one of
    /// `folders`, and no link may lead outside.
    fn resolve(&self, relative: &str, folders: &[&str]) -> Result<PathBuf> {
        let refused = || {
            refuse(
                code::INVALID_ARGUMENTS,
                "a file is missing, or is not a regular file in the job's folder",
            )
        };
        let mut parts = Path::new(relative).components();
        let Some(Component::Normal(first)) = parts.next() else {
            return Err(refused());
        };
        let folder = folders
            .iter()
            .find(|folder| first == **folder)
            .ok_or_else(refused)?;
        if !parts.all(|part| matches!(part, Component::Normal(_))) {
            return Err(refused());
        }
        let path = self.path.join(relative);
        let parent = path.parent().ok_or_else(refused)?;
        // Comparing two canonical paths alone would also approve a replaced
        // output root. Require real directories all the way back to the job.
        files::check_dirs(parent, Path::new(relative).components().count())
            .map_err(|_invalid_directory| refused())?;
        let is_file = fs::symlink_metadata(&path)
            .is_ok_and(|metadata| metadata.is_file() && !files::is_link(&metadata));
        let inside = match (path.canonicalize(), self.path.join(folder).canonicalize()) {
            (Ok(path), Ok(folder)) => path.starts_with(folder),
            _ => false,
        };
        if is_file && inside {
            Ok(path)
        } else {
            Err(refused())
        }
    }

    /// Files of this job that its plugin passes to another plugin.
    pub fn sources(&self, inputs: &[FileRef]) -> Result<Vec<Source>> {
        inputs
            .iter()
            .map(|input| {
                Ok(Source {
                    slot: input.slot.clone(),
                    path: self.resolve(&input.path, &[IN, WORK, OUT])?,
                    media: input.media.clone(),
                    is_stored: Path::new(&input.path).starts_with(IN),
                })
            })
            .collect()
    }

    /// Check everything the plugin says it produced.
    pub fn outputs(&self, outputs: &[FileRef], slots: &[Slot]) -> Result<Vec<Output>> {
        check_slots(
            slots,
            outputs
                .iter()
                .map(|output| (output.slot.as_str(), output.media.as_str())),
        )
        .map_err(|problem| broken_output(&problem))?;
        let mut seen = std::collections::BTreeSet::new();
        outputs
            .iter()
            .map(|output| {
                let path = self
                    .resolve(&output.path, &[OUT])
                    .map_err(|error| broken_output(&error.message))?;
                if !seen.insert(path.clone()) {
                    return Err(broken_output("a file is reported twice"));
                }
                Ok(Output {
                    slot: output.slot.clone(),
                    media: output.media.clone(),
                    path,
                })
            })
            .collect()
    }

    /// Take over the outputs of a call that this job made.
    pub fn receive(&self, child: &Self, outputs: Vec<Output>) -> Result<Vec<FileRef>> {
        if outputs.is_empty() {
            return Ok(Vec::new());
        }
        // Stage in the child job, which is discarded on failure. Publish the
        // entire batch with one rename. Slot paths need not have unique leaves.
        let batch = child.path.join("delivery");
        let relative = format!("{WORK}/{}", child.id);
        let destination = self.path.join(&relative);
        let deliver = || -> io::Result<Vec<FileRef>> {
            if destination.try_exists()? {
                return Err(io::Error::from(io::ErrorKind::AlreadyExists));
            }
            fs::create_dir(&batch)?;
            let mut files = Vec::with_capacity(outputs.len());
            for (index, output) in outputs.into_iter().enumerate() {
                let leaf = format!("{index}/{}", output.name());
                fs::create_dir(batch.join(index.to_string()))?;
                fs::rename(&output.path, batch.join(&leaf))?;
                files.push(FileRef {
                    slot: output.slot,
                    path: format!("{relative}/{leaf}"),
                    media: output.media,
                });
            }
            fs::rename(batch, destination)?;
            Ok(files)
        };
        deliver().map_err(failed("An output could not be delivered"))
    }
}

impl Drop for JobFolder {
    fn drop(&mut self) {
        retire_folder(std::mem::take(&mut self.path), self.cleanup.take());
    }
}

fn broken_output(problem: &str) -> CallError {
    refuse(
        code::INTERNAL,
        format!("the plugin returned files that do not match its manifest: {problem}"),
    )
}

/// Check the slot, media type and number of files.
///
/// # Errors
/// Describes the first mismatch.
pub fn check_slots<'a>(
    slots: &[Slot],
    given: impl Iterator<Item = (&'a str, &'a str)>,
) -> Result<(), String> {
    let mut counts: BTreeMap<&str, u32> = BTreeMap::new();
    for (name, media) in given {
        let slot = slots
            .iter()
            .find(|slot| slot.name == name)
            .ok_or_else(|| format!("there is no slot '{name}'"))?;
        if !slot.media.iter().any(|allowed| allowed == media) {
            return Err(format!(
                "slot '{name}' accepts {}, not '{media}'",
                slot.media.join(", ")
            ));
        }
        let count = counts.entry(name).or_default();
        *count = count.saturating_add(1);
    }
    for slot in slots {
        let count = counts.get(slot.name.as_str()).copied().unwrap_or(0);
        if count < slot.min || count > slot.max {
            return Err(format!(
                "slot '{}' needs {} to {} files, not {count}",
                slot.name, slot.min, slot.max
            ));
        }
    }
    Ok(())
}

/// Save outputs into a folder of the operator: all of them or none. An
/// existing file is never replaced.
pub fn save_outputs(outputs: &[Output], folder: &Path) -> Result<Vec<PathBuf>> {
    let mut saved = Vec::new();
    let mut save = || -> io::Result<()> {
        fs::create_dir_all(folder)?;
        for output in outputs {
            let target = free_name(folder, &output.name())?;
            saved.push(target.clone());
            // The empty file only reserved the name.
            if fs::rename(&output.path, &target).is_err() {
                fs::copy(&output.path, &target)?;
            }
        }
        Ok(())
    };
    if let Err(error) = save() {
        for path in &saved {
            // The original error is the one to report.
            let _ = fs::remove_file(path);
        }
        return Err(failed("The outputs could not be saved")(error));
    }
    Ok(saved)
}

/// Create `name` in `folder`, or `name` with a number if it is taken.
fn free_name(folder: &Path, name: &str) -> io::Result<PathBuf> {
    let (stem, extension) = match name.rsplit_once('.') {
        Some((stem, extension)) if !stem.is_empty() => (stem, format!(".{extension}")),
        _ => (name, String::new()),
    };
    let mut candidate = folder.join(name);
    for number in 2..1000_u32 {
        match fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&candidate)
        {
            Ok(_) => return Ok(candidate),
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
                candidate = folder.join(format!("{stem}-{number}{extension}"));
            }
            Err(error) => return Err(error),
        }
    }
    Err(io::ErrorKind::AlreadyExists.into())
}

/// Hard links share content and mode. Only a file that is read-only already is
/// linked, so neither side changes for the other.
#[cfg(unix)]
fn link(source: &Path, target: &Path) -> bool {
    use std::os::unix::fs::PermissionsExt as _;
    let is_read_only = fs::symlink_metadata(source).is_ok_and(|metadata| {
        metadata.is_file() && metadata.permissions().mode() & 0o7777 == READ_ONLY
    });
    is_read_only && fs::hard_link(source, target).is_ok()
}

#[cfg(not(unix))]
const fn link(_source: &Path, _target: &Path) -> bool {
    false
}

#[cfg(unix)]
fn make_read_only(path: &Path) -> io::Result<()> {
    use std::os::unix::fs::PermissionsExt as _;
    fs::set_permissions(path, fs::Permissions::from_mode(READ_ONLY))
}

/// Only a complete measurement can establish compliance.
fn folder_size(folder: &Path) -> io::Result<u64> {
    let mut total = 0_u64;
    let mut waiting = vec![folder.to_owned()];
    while let Some(folder) = waiting.pop() {
        for entry in fs::read_dir(folder)? {
            let entry = entry?;
            let metadata = entry.metadata()?;
            if metadata.is_dir() {
                waiting.push(entry.path());
            } else {
                total = total.saturating_add(metadata.len());
            }
        }
    }
    Ok(total)
}

#[cfg(test)]
#[path = "../../tests/unit/plugins/job_files.rs"]
mod tests;
