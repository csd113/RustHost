//! What a plugin writes to its standard error, in a small file of its own.

use std::{
    path::Path,
    sync::{Mutex, PoisonError},
};

use tokio::io::{AsyncBufReadExt as _, AsyncRead, AsyncReadExt as _, BufReader};

use super::{RotatingFile, announce, file::open_private};
use crate::platform::storage::{files, private_dir::restrict_to_owner};

/// Size of each file; a few rotated ones are kept.
const MAX_BYTES: u64 = 1024 * 1024;
const MAX_LINE_BYTES: u64 = 8 * 1024;

/// Shared by all processes of one plugin.
pub struct PluginLog(Option<Mutex<RotatingFile>>);

impl PluginLog {
    /// A plugin also runs without a log file, so a failure is only reported.
    pub fn open(path: &Path) -> Self {
        let open = || {
            if let Some(folder) = path.parent() {
                files::check_dirs(folder, 3)?;
                files::create_dir_all(folder)?;
                restrict_to_owner(folder)?;
            }
            RotatingFile::with("plugin log", path, MAX_BYTES, open_private)
        };
        Self(
            open()
                .inspect_err(|error| log::warn!("A plugin log cannot be written: {error}"))
                .ok()
                .map(Mutex::new),
        )
    }

    pub fn write(&self, line: &str) {
        let Some(file) = &self.0 else {
            return;
        };
        let notice = file
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .write_line(line);
        if let Some(notice) = notice {
            announce(&notice);
        }
    }

    /// Copy lines until the stream ends. Long lines are split.
    pub async fn copy_from(&self, stream: impl AsyncRead + Unpin) {
        let mut stream = BufReader::new(stream);
        let mut line = Vec::new();
        loop {
            line.clear();
            let read = (&mut stream)
                .take(MAX_LINE_BYTES)
                .read_until(b'\n', &mut line)
                .await;
            if !matches!(read, Ok(count) if count > 0) {
                return;
            }
            self.write(String::from_utf8_lossy(&line).trim_end());
        }
    }
}
