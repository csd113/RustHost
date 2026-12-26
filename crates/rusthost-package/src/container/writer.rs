//! Writes the strict ZIP subset that [`super::zip_rules`] reads, always in the
//! same way: sorted by path, deflate at a fixed level, and a fixed time.

use std::{
    collections::BTreeMap,
    fs::File,
    io::{self, BufWriter, Read as _, Seek as _, SeekFrom, Write},
    path::{Path, PathBuf},
};

use flate2::{Compression, CrcWriter, write::DeflateEncoder};

use super::{
    sums::{Hashing, SIGNATURE, SUMS, Sums},
    tree::{Identity, Tree},
    work::{Watched, Work},
    zip_rules::{CENTRAL_SIGNATURE, DEFLATE, END_SIGNATURE, LOCAL_SIGNATURE, UNIX_REGULAR},
};
use crate::problem::{Error, Problems};

const LEVEL: u32 = 9;
/// ZIP 2.0, which has deflate.
const VERSION: u16 = 20;
/// Written by a Unix system, so that the mode below has a meaning.
const MADE_BY: u16 = 0x0300 | VERSION;
/// 1980-01-01 00:00, the first time that ZIP knows.
const TIME: u16 = 0;
const DATE: u16 = 0x0021;
const MODE: u32 = UNIX_REGULAR | 0o644;
/// Where the checksum and the sizes are in a local header.
const LOCAL_SIZES: u64 = 14;

/// A checked entry streams from the same opened package on both passes.
/// Re-signing needs no unpacking directory or executable files.
#[cfg(feature = "pack")]
pub struct Archived {
    file: std::sync::Arc<File>,
    entry: super::zip_rules::Entry,
}

#[cfg(feature = "pack")]
pub fn archive_inputs(contents: super::Contents) -> io::Result<BTreeMap<String, Input>> {
    let super::Source::Archive { file, entries } = contents.source else {
        return Err(io::Error::other("only a package file can be signed"));
    };
    let file = std::sync::Arc::new(file);
    Ok(entries
        .into_iter()
        .filter(|(name, _)| !matches!(name.as_str(), SUMS | SIGNATURE))
        .map(|(name, entry)| {
            let entry = Archived {
                file: std::sync::Arc::clone(&file),
                entry,
            };
            (name, Input::Archived(entry))
        })
        .collect())
}

/// The content of one entry.
pub enum Input {
    /// A file reached through its source root on both passes.
    File {
        root: Tree,
        relative: PathBuf,
        size: u64,
        id: Identity,
    },
    /// The binary is a separate explicit input, often outside the source
    /// tree and hard-linked by Cargo. Keep the opened file, not its path.
    #[cfg(feature = "pack")]
    Binary {
        file: File,
        size: u64,
    },
    #[cfg(feature = "pack")]
    Archived(Archived),
    Bytes(Vec<u8>),
}

impl Input {
    pub fn source(root: &Tree, name: &str, size: u64) -> io::Result<Self> {
        let file = root.file(Path::new(name))?;
        let id = Identity::of(&file)?;
        Ok(Self::File {
            root: root.clone(),
            relative: PathBuf::from(name),
            size,
            id,
        })
    }

    pub fn size(&self) -> u64 {
        match self {
            Self::File {
                root: _,
                relative: _,
                size,
                id: _,
            } => *size,
            #[cfg(feature = "pack")]
            Self::Binary { file: _, size } => *size,
            #[cfg(feature = "pack")]
            Self::Archived(entry) => entry.entry.size,
            Self::Bytes(bytes) => u64::try_from(bytes.len()).unwrap_or(u64::MAX),
        }
    }

    fn copy(&self, output: &mut impl Write) -> io::Result<()> {
        let mut file = match self {
            Self::File {
                root,
                relative,
                size: _,
                id,
            } => {
                let file = root.file(relative)?;
                if Identity::of(&file)? != *id {
                    return Err(io::Error::other(
                        "a source file was replaced during packaging",
                    ));
                }
                file
            }
            #[cfg(feature = "pack")]
            Self::Binary { file, size: _ } => {
                let mut file = file.try_clone()?;
                file.rewind()?;
                file
            }
            #[cfg(feature = "pack")]
            Self::Archived(entry) => return entry.entry.copy(&entry.file, output),
            Self::Bytes(bytes) => return output.write_all(bytes),
        }
        .take(self.size().saturating_add(1));
        if io::copy(&mut file, output)? == self.size() {
            Ok(())
        } else {
            Err(io::Error::other(
                "a source file changed size during packaging",
            ))
        }
    }
}

/// How many bytes [`write_archive`] counts for these files.
pub fn bytes_of_work(files: &BTreeMap<String, Input>) -> u64 {
    files
        .values()
        .fold(0_u64, |sum, input| sum.saturating_add(input.size()))
        .saturating_mul(2)
}

/// Write `files` with their `package.sums`, and with its signature if there is
/// one, to the empty file `output`.
pub fn write_archive(
    output: File,
    mut files: BTreeMap<String, Input>,
    signature: Option<String>,
    work: &mut Work<'_>,
) -> Result<(), Error> {
    let mut sums = Sums::default();
    for (name, input) in &files {
        let mut hash = Hashing::new(Watched {
            inner: io::sink(),
            work,
        });
        input.copy(&mut hash)?;
        sums.insert(name.clone(), hash.finish().1);
    }
    files.insert(SUMS.to_owned(), Input::Bytes(sums.render().into_bytes()));
    if let Some(signature) = signature {
        files.insert(SIGNATURE.to_owned(), Input::Bytes(signature.into_bytes()));
    }
    let count = u16::try_from(files.len())
        .ok()
        .filter(|count| *count < u16::MAX)
        .ok_or_else(too_large)?;
    let mut archive = BufWriter::new(output);
    let mut directory = Vec::new();
    for (name, input) in &files {
        write_entry(&mut archive, &mut directory, name, input, work)?;
    }
    let start = offset(&mut archive)?;
    archive.write_all(&directory)?;
    let size = u32::try_from(directory.len()).map_err(|_error| too_large())?;
    put32(&mut archive, END_SIGNATURE)?;
    // No other disks.
    put32(&mut archive, 0)?;
    put16(&mut archive, count)?;
    put16(&mut archive, count)?;
    put32(&mut archive, size)?;
    put32(&mut archive, start)?;
    put16(&mut archive, 0)?;
    archive.flush()?;
    archive.get_ref().sync_all()?;
    Ok(())
}

fn too_large() -> Error {
    Problems::one(
        "archive-structure",
        "archive",
        "a package may have at most 65,534 files and 4 GiB",
    )
    .into()
}

fn offset(archive: &mut BufWriter<File>) -> Result<u32, Error> {
    u32::try_from(archive.stream_position()?).map_err(|_error| too_large())
}

fn put16(output: &mut impl Write, value: u16) -> io::Result<()> {
    output.write_all(&value.to_le_bytes())
}

fn put32(output: &mut impl Write, value: u32) -> io::Result<()> {
    output.write_all(&value.to_le_bytes())
}

/// The fields that both headers have, from the version to the sizes.
fn put_shared(output: &mut impl Write, sizes: [u32; 3]) -> io::Result<()> {
    // No flags.
    for value in [VERSION, 0, DEFLATE, TIME, DATE] {
        put16(output, value)?;
    }
    for value in sizes {
        put32(output, value)?;
    }
    Ok(())
}

fn write_entry(
    archive: &mut BufWriter<File>,
    directory: &mut Vec<u8>,
    name: &str,
    input: &Input,
    work: &mut Work<'_>,
) -> Result<(), Error> {
    let start = offset(archive)?;
    let length = u16::try_from(name.len()).map_err(|_error| too_large())?;
    put32(archive, LOCAL_SIGNATURE)?;
    put_shared(archive, [0; 3])?;
    put16(archive, length)?;
    put16(archive, 0)?;
    archive.write_all(name.as_bytes())?;
    let data = offset(archive)?;
    let encoder = DeflateEncoder::new(&mut *archive, Compression::new(LEVEL));
    let mut content = CrcWriter::new(Watched {
        inner: encoder,
        work,
    });
    input.copy(&mut content)?;
    let checksum = content.crc().sum();
    content.into_inner().inner.finish()?;
    let end = offset(archive)?;
    let size = u32::try_from(input.size()).map_err(|_error| too_large())?;
    let sizes = [checksum, end.saturating_sub(data), size];
    archive.seek(SeekFrom::Start(
        u64::from(start).saturating_add(LOCAL_SIZES),
    ))?;
    for value in sizes {
        put32(archive, value)?;
    }
    archive.seek(SeekFrom::Start(u64::from(end)))?;
    put32(directory, CENTRAL_SIGNATURE)?;
    put16(directory, MADE_BY)?;
    put_shared(directory, sizes)?;
    put16(directory, length)?;
    // No extra field, comment, other disk or internal attributes.
    for _ in 0..4 {
        put16(directory, 0)?;
    }
    put32(directory, MODE << 16)?;
    put32(directory, start)?;
    directory.extend_from_slice(name.as_bytes());
    Ok(())
}
