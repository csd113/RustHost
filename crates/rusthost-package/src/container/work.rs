//! Progress and cancellation of long work on package files.

use std::io::{self, Write};

/// Counts the bytes that were read or written, and can end the work.
pub struct Work<'a> {
    done: u64,
    total: u64,
    report: Box<dyn FnMut(u64, u64) -> bool + 'a>,
}

impl<'a> Work<'a> {
    /// `report` hears how many bytes of how many are done. If it answers
    /// `false`, the work ends with an error and leaves nothing behind.
    pub fn new(report: impl FnMut(u64, u64) -> bool + 'a) -> Self {
        Self {
            done: 0,
            total: 0,
            report: Box::new(report),
        }
    }

    /// Nobody watches it, and nobody ends it.
    #[must_use]
    pub fn unwatched() -> Self {
        Self::new(|_, _| true)
    }

    /// Announce more bytes.
    pub const fn expect(&mut self, bytes: u64) {
        self.total = self.total.saturating_add(bytes);
    }

    fn add(&mut self, count: usize) -> io::Result<()> {
        let count = u64::try_from(count).unwrap_or(u64::MAX);
        self.done = self.done.saturating_add(count).min(self.total);
        if (self.report)(self.done, self.total) {
            Ok(())
        } else {
            Err(io::Error::other("the work was cancelled"))
        }
    }
}

/// Counts everything that is written to `inner`.
pub struct Watched<'w, 'a, W> {
    pub inner: W,
    pub work: &'w mut Work<'a>,
}

impl<W: Write> Write for Watched<'_, '_, W> {
    fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
        let count = self.inner.write(buffer)?;
        self.work.add(count)?;
        Ok(count)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}
