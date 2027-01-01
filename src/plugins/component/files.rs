//! A grant exists in one store only. Guest values never form paths.

use std::{collections::HashMap, fs::File, io::Write as _};

use ring::rand::{SecureRandom as _, SystemRandom};
use rusthost_package::manifest::{MAX_COMPONENT_FILES, Slot};
use rusthost_plugin::protocol::FileRef;

use super::{Input, limit};
use crate::platform::storage::files::read_bounded;
use crate::plugins::{
    failure::{CallError, Result, code, refuse},
    jobs::files::{JobFolder, Source},
};

const MAX_BYTES: u64 = 4 * 1024 * 1024;

struct Pending {
    slot: String,
    media: String,
    bytes: Option<Vec<u8>>,
}

#[derive(Default)]
pub(super) struct Files {
    inputs: HashMap<u64, Vec<u8>>,
    slots: Vec<Slot>,
    outputs: Vec<Pending>,
    writers: HashMap<u64, usize>,
    left: u64,
}

fn invalid() -> CallError {
    refuse(
        code::INVALID_ARGUMENTS,
        "invalid or consumed component file grant",
    )
}

fn handle() -> Result<u64> {
    let mut bytes = [0; 8];
    SystemRandom::new()
        .fill(&mut bytes)
        .map_err(|_error| refuse(code::UNAVAILABLE, "cannot issue a file grant"))?;
    Ok(u64::from_le_bytes(bytes))
}

impl Files {
    pub(super) fn load(
        sources: Vec<Source>,
        slots: Vec<Slot>,
        max_output: u64,
    ) -> Result<(Self, Vec<Input>)> {
        if u32::try_from(sources.len()).unwrap_or(u32::MAX) > MAX_COMPONENT_FILES {
            return Err(limit());
        }
        let mut files = Self {
            slots,
            left: max_output.min(MAX_BYTES),
            ..Self::default()
        };
        let mut inputs = Vec::with_capacity(sources.len());
        let mut left = MAX_BYTES;
        for source in sources {
            let bytes = read_bounded(&source.path, left).map_err(|error| {
                if error.kind() == std::io::ErrorKind::InvalidData {
                    limit()
                } else {
                    invalid()
                }
            })?;
            let size = u64::try_from(bytes.len()).map_err(|_error| limit())?;
            left = left.checked_sub(size).ok_or_else(limit)?;
            let handle = handle()?;
            if files.inputs.insert(handle, bytes).is_some() {
                return Err(invalid());
            }
            inputs.push(Input {
                slot: source.slot,
                media: source.media,
                size,
                handle,
            });
        }
        Ok((files, inputs))
    }

    pub(super) fn read(&mut self, handle: u64) -> Result<Vec<u8>> {
        self.inputs.remove(&handle).ok_or_else(invalid)
    }

    pub(super) fn open(&mut self, slot: String, media: String) -> Result<u64> {
        let allowed = self
            .slots
            .iter()
            .find(|s| s.name == slot && s.media.contains(&media))
            .ok_or_else(invalid)?;
        let count = self.outputs.iter().filter(|o| o.slot == slot).count();
        if count >= usize::try_from(allowed.max).unwrap_or(usize::MAX) {
            return Err(invalid());
        }
        if u32::try_from(self.outputs.len()).unwrap_or(u32::MAX) >= MAX_COMPONENT_FILES {
            return Err(limit());
        }
        let id = handle()?;
        if self.inputs.contains_key(&id) || self.writers.insert(id, self.outputs.len()).is_some() {
            return Err(invalid());
        }
        self.outputs.push(Pending {
            slot,
            media,
            bytes: None,
        });
        Ok(id)
    }

    pub(super) fn write(&mut self, handle: u64, bytes: Vec<u8>) -> Result<()> {
        let index = self.writers.remove(&handle).ok_or_else(invalid)?;
        let output = self.outputs.get_mut(index).ok_or_else(invalid)?;
        let size = u64::try_from(bytes.len()).map_err(|_error| limit())?;
        self.left = self.left.checked_sub(size).ok_or_else(limit)?;
        output.bytes = Some(bytes);
        Ok(())
    }

    /// `JobFolder` and the existing broker verify the complete batch again
    /// before the app adopts it in the job completion transaction.
    pub(super) fn stage(self, folder: &JobFolder) -> Result<Vec<FileRef>> {
        if !self.writers.is_empty() {
            return Err(invalid());
        }
        self.outputs
            .into_iter()
            .enumerate()
            .map(|(index, output)| {
                let bytes = output.bytes.ok_or_else(invalid)?;
                let path = format!("out/{index}");
                File::create_new(folder.path.join(&path))
                    .and_then(|mut f| f.write_all(&bytes))
                    .map_err(|_error| refuse(code::INTERNAL, "could not stage component output"))?;
                Ok(FileRef {
                    slot: output.slot,
                    media: output.media,
                    path,
                })
            })
            .collect()
    }
}
