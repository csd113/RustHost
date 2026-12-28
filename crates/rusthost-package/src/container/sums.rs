//! `package.sums`: one SHA-256 line for every other file, sorted by path.

use std::{collections::BTreeMap, fmt::Write as _, io};

use ring::digest::{Context, SHA256, digest};

use crate::problem::Problems;

pub const SUMS: &str = "package.sums";
pub const SIGNATURE: &str = "package.sums.minisig";

/// Lowercase hexadecimal.
#[must_use]
pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().fold(String::new(), |mut text, byte| {
        let _ = write!(text, "{byte:02x}");
        text
    })
}

/// SHA-256 of everything written, passed on to `W`.
pub struct Hashing<W> {
    inner: W,
    context: Context,
    count: u64,
}

impl<W: io::Write> Hashing<W> {
    pub fn new(inner: W) -> Self {
        Self {
            inner,
            context: Context::new(&SHA256),
            count: 0,
        }
    }

    /// The destination, the digest in hexadecimal and the number of bytes.
    pub fn finish(self) -> (W, String, u64) {
        (self.inner, hex(self.context.finish().as_ref()), self.count)
    }
}

impl<W: io::Write> io::Write for Hashing<W> {
    fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
        let written = self.inner.write(buffer)?;
        self.context.update(buffer.get(..written).unwrap_or(buffer));
        self.count = self
            .count
            .saturating_add(u64::try_from(written).unwrap_or(u64::MAX));
        Ok(written)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

/// SHA-256 of `bytes` in hexadecimal.
#[must_use]
pub fn sha256(bytes: &[u8]) -> String {
    hex(digest(&SHA256, bytes).as_ref())
}

#[must_use]
pub fn is_sha256(text: &str) -> bool {
    text.len() == 64
        && text
            .bytes()
            .all(|byte| byte.is_ascii_digit() || matches!(byte, b'a'..=b'f'))
}

/// Digests by path.
#[derive(Debug, Clone, Default)]
pub struct Sums(BTreeMap<String, String>);

impl Sums {
    pub fn insert(&mut self, path: String, digest: String) {
        self.0.insert(path, digest);
    }

    #[must_use]
    pub fn get(&self, path: &str) -> Option<&str> {
        self.0.get(path).map(String::as_str)
    }

    pub fn paths(&self) -> impl Iterator<Item = &str> {
        self.0.keys().map(String::as_str)
    }

    /// The exact file content. `sha256sum -c` accepts it.
    #[must_use]
    pub fn render(&self) -> String {
        self.0
            .iter()
            .fold(String::new(), |mut text, (path, digest)| {
                let _ = writeln!(text, "{digest}  {path}");
                text
            })
    }

    /// Accept only the text [`Self::render`] writes, so one set of files has
    /// exactly one digest.
    ///
    /// # Errors
    /// Fails for any other text.
    pub fn parse(bytes: &[u8]) -> Result<Self, Problems> {
        let invalid = |message: &str| Problems::one("sums-invalid", SUMS, message);
        let text = str::from_utf8(bytes).map_err(|_error| invalid("must be plain text"))?;
        let mut sums = Self::default();
        for line in text.lines() {
            let (digest, path) = line
                .split_once("  ")
                .filter(|(digest, _)| is_sha256(digest))
                .ok_or_else(|| invalid("every line must be a SHA-256, two spaces and a path"))?;
            sums.insert(path.to_owned(), digest.to_owned());
        }
        if sums.render() != text {
            return Err(invalid("lines must be unique and sorted by path"));
        }
        Ok(sums)
    }
}
