//! Reads the strict ZIP subset that packages use.
//!
//! ZIP readers disagree about archives with prefixes, trailing data, gaps or
//! headers that contradict each other. Refusing all of those means every tool
//! sees the same content that was signed.

use std::{
    fs::File,
    io::{self, BufReader, Read, Seek as _, SeekFrom, Write},
};

use flate2::{CrcReader, bufread::DeflateDecoder};

use super::path;
use crate::problem::{Error, Problems};

const END_BYTES: usize = 22;
const CENTRAL_BYTES: usize = 46;
const LOCAL_BYTES: usize = 30;
pub(super) const END_SIGNATURE: u32 = 0x0605_4b50;
pub(super) const CENTRAL_SIGNATURE: u32 = 0x0201_4b50;
pub(super) const LOCAL_SIGNATURE: u32 = 0x0403_4b50;
/// Largest central directory: 20,000 files with the longest names fit easily.
const MAX_DIRECTORY_BYTES: u32 = 64 * 1024 * 1024;
/// Set by tools that mark names as UTF-8. Harmless for ASCII names.
const FLAG_UTF8: u16 = 0x0800;
const UNIX_TYPE_MASK: u32 = 0o170_000;
pub(super) const UNIX_REGULAR: u32 = 0o100_000;

const STORED: u16 = 0;
pub(super) const DEFLATE: u16 = 8;

pub(super) struct Entry {
    pub(super) name: String,
    pub(super) compressed: u64,
    pub(super) size: u64,
    deflated: bool,
    crc: u32,
    /// Where the compressed data ends.
    end: u64,
}

impl Entry {
    /// Write the content to `output`, and require exactly what the headers
    /// announce. Damaged data is reported as [`io::ErrorKind::InvalidData`].
    pub(super) fn copy(&self, archive: &File, output: &mut dyn Write) -> io::Result<()> {
        let mut input = self.data(archive);
        let (copied, crc, used) = if self.deflated {
            let mut reader = CrcReader::new(DeflateDecoder::new(input));
            let copied = copy_at_most(&mut reader, self.size, output)?;
            (copied, reader.crc().sum(), reader.get_ref().total_in())
        } else {
            let mut reader = CrcReader::new(&mut input);
            let copied = copy_at_most(&mut reader, self.size, output)?;
            (copied, reader.crc().sum(), copied)
        };
        if (copied, crc, used) != (self.size, self.crc, self.compressed) {
            return Err(io::ErrorKind::InvalidData.into());
        }
        Ok(())
    }

    /// At most `max` bytes from the start, without checking them.
    pub(super) fn head(&self, archive: &File, max: u64) -> io::Result<Vec<u8>> {
        let mut input = self.data(archive);
        let mut head = Vec::new();
        if self.deflated {
            DeflateDecoder::new(input).take(max).read_to_end(&mut head)
        } else {
            (&mut input).take(max).read_to_end(&mut head)
        }
        .map_err(damaged)?;
        Ok(head)
    }

    fn data<'a>(&self, archive: &'a File) -> BufReader<io::Take<Cursor<'a>>> {
        let offset = self.end.saturating_sub(self.compressed);
        BufReader::new(Cursor { archive, offset }.take(self.compressed))
    }
}

/// Each entry keeps its own position, including across progress callbacks.
struct Cursor<'a> {
    archive: &'a File,
    offset: u64,
}

impl Read for Cursor<'_> {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        #[cfg(unix)]
        let read = std::os::unix::fs::FileExt::read_at(self.archive, buffer, self.offset)?;
        #[cfg(windows)]
        let read = std::os::windows::fs::FileExt::seek_read(self.archive, buffer, self.offset)?;
        self.offset = self
            .offset
            .saturating_add(u64::try_from(read).map_err(io::Error::other)?);
        Ok(read)
    }
}

/// Copy up to one byte more than `expected`, so that a longer stream is
/// noticed without being unpacked.
fn copy_at_most(input: &mut impl Read, expected: u64, output: &mut dyn Write) -> io::Result<u64> {
    let mut buffer = vec![0; 64 * 1024];
    let mut input = input.take(expected.saturating_add(1));
    let mut copied = 0_u64;
    loop {
        let count = input.read(&mut buffer).map_err(damaged)?;
        if count == 0 {
            return Ok(copied);
        }
        output.write_all(buffer.get(..count).unwrap_or_default())?;
        copied = copied.saturating_add(u64::try_from(count).map_err(io::Error::other)?);
    }
}

/// The decoder reports invalid data in several ways.
fn damaged(error: io::Error) -> io::Error {
    match error.kind() {
        io::ErrorKind::InvalidInput | io::ErrorKind::UnexpectedEof => {
            io::ErrorKind::InvalidData.into()
        }
        _ => error,
    }
}

/// Fields that the local and central headers must agree on.
#[derive(PartialEq, Eq)]
struct Shared {
    needed: u16,
    flags: u16,
    method: u16,
    time: u16,
    date: u16,
    crc: u32,
    compressed: u32,
    size: u32,
}

struct Bytes<'a>(&'a [u8]);

impl<'a> Bytes<'a> {
    fn take(&mut self, count: usize) -> io::Result<&'a [u8]> {
        let (head, rest) = self
            .0
            .split_at_checked(count)
            .ok_or(io::ErrorKind::UnexpectedEof)?;
        self.0 = rest;
        Ok(head)
    }

    fn u16(&mut self) -> io::Result<u16> {
        let bytes = self.take(2)?.try_into().map_err(io::Error::other)?;
        Ok(u16::from_le_bytes(bytes))
    }

    fn u32(&mut self) -> io::Result<u32> {
        let bytes = self.take(4)?.try_into().map_err(io::Error::other)?;
        Ok(u32::from_le_bytes(bytes))
    }

    fn shared(&mut self) -> io::Result<Shared> {
        Ok(Shared {
            needed: self.u16()?,
            flags: self.u16()?,
            method: self.u16()?,
            time: self.u16()?,
            date: self.u16()?,
            crc: self.u32()?,
            compressed: self.u32()?,
            size: self.u32()?,
        })
    }
}

fn refuse(message: &str) -> Error {
    Problems::one("archive-structure", "archive", message).into()
}

fn read_at<const N: usize>(file: &mut File, offset: u64) -> io::Result<[u8; N]> {
    let mut buffer = [0; N];
    file.seek(SeekFrom::Start(offset))?;
    file.read_exact(&mut buffer)?;
    Ok(buffer)
}

/// Check the whole structure and list the entries.
pub(super) fn scan(file: &mut File, max_files: u64) -> Result<Vec<Entry>, Error> {
    let length = file.metadata()?.len();
    let end_offset = length
        .checked_sub(u64::try_from(END_BYTES).map_err(io::Error::other)?)
        .ok_or_else(|| refuse("this is not a ZIP archive"))?;
    let end: [u8; END_BYTES] = read_at(file, end_offset)?;
    let mut end = Bytes(&end);
    if end.u32()? != END_SIGNATURE {
        return Err(refuse(
            "this is not a ZIP archive, or it has a comment or data after its end",
        ));
    }
    let disks = (end.u16()?, end.u16()?);
    let (here, count) = (end.u16()?, end.u16()?);
    let (directory_size, directory_offset) = (end.u32()?, end.u32()?);
    if end.u16()? != 0 {
        return Err(refuse("archive comments are not allowed"));
    }
    if disks != (0, 0) || here != count || count == u16::MAX || directory_offset == u32::MAX {
        return Err(refuse("split and ZIP64 archives are not allowed"));
    }
    if u64::from(directory_offset).checked_add(u64::from(directory_size)) != Some(end_offset) {
        return Err(refuse("there is data before or after the archive"));
    }
    if u64::from(count) > max_files {
        return Err(Problems::one(
            "limit-files",
            "archive",
            format!("{count} files exceed the limit of {max_files}"),
        )
        .into());
    }
    if directory_size > MAX_DIRECTORY_BYTES {
        return Err(refuse("the file list is too large"));
    }
    let mut directory = vec![0; usize::try_from(directory_size).map_err(io::Error::other)?];
    file.seek(SeekFrom::Start(u64::from(directory_offset)))?;
    file.read_exact(&mut directory)?;
    let mut directory = Bytes(&directory);
    let mut found = Vec::with_capacity(usize::from(count));
    let mut problems = Problems::new();
    for _ in 0..count {
        let (entry, offset, shared) = central_entry(&mut directory, &mut problems)?;
        found.push((offset, entry, shared));
    }
    if !directory.0.is_empty() {
        return Err(refuse("the file list has unexpected content"));
    }
    found.sort_by_key(|(offset, _, _)| *offset);
    let mut next = 0_u64;
    for (offset, entry, shared) in &mut found {
        if u64::from(*offset) != next {
            return Err(refuse("there is data between the files"));
        }
        next = check_local(file, next, entry, shared)?;
        entry.end = next;
    }
    if next != u64::from(directory_offset) {
        return Err(refuse("there is data between the files"));
    }
    Ok(problems.into_result(found.into_iter().map(|(_, entry, _)| entry).collect())?)
}

fn central_entry(
    directory: &mut Bytes<'_>,
    problems: &mut Problems,
) -> Result<(Entry, u32, Shared), Error> {
    let mut header = Bytes(directory.take(CENTRAL_BYTES)?);
    if header.u32()? != CENTRAL_SIGNATURE {
        return Err(refuse("the file list is damaged"));
    }
    let _made_by = header.u16()?;
    let shared = header.shared()?;
    let name_length = usize::from(header.u16()?);
    let (extra, comment, disk) = (header.u16()?, header.u16()?, header.u16()?);
    let _internal = header.u16()?;
    let attributes = header.u32()?;
    let mode = attributes >> 16;
    let offset = header.u32()?;
    let name = String::from_utf8_lossy(directory.take(name_length)?).into_owned();
    let mut report = |message: &str| problems.push("archive-entry", name.as_str(), message);
    if extra != 0 || comment != 0 || disk != 0 {
        // Lengths beyond this point would no longer line up.
        return Err(Problems::one(
            "archive-entry",
            name.as_str(),
            "extra fields and comments are not allowed",
        )
        .into());
    }
    if shared.flags & !FLAG_UTF8 != 0 {
        report("encrypted and streamed entries are not allowed");
    }
    if !matches!(shared.method, STORED | DEFLATE) {
        report("only stored and deflate entries are allowed");
    }
    let file_type = mode & UNIX_TYPE_MASK;
    if attributes & 0x10 != 0 || name.ends_with('/') || !matches!(file_type, 0 | UNIX_REGULAR) {
        report("only regular files are allowed; no folders, links or devices");
    } else if let Some(problem) = path::problem(&name) {
        problems.push("path-unsafe", name.as_str(), problem);
    }
    let entry = Entry {
        name,
        compressed: u64::from(shared.compressed),
        size: u64::from(shared.size),
        deflated: shared.method == DEFLATE,
        crc: shared.crc,
        end: 0,
    };
    Ok((entry, offset, shared))
}

/// Compare the local header, and return the offset just after the entry.
fn check_local(
    file: &mut File,
    offset: u64,
    entry: &Entry,
    central: &Shared,
) -> Result<u64, Error> {
    let disagree = || {
        Problems::one(
            "archive-entry",
            entry.name.as_str(),
            "the two headers of this file disagree",
        )
    };
    let header: [u8; LOCAL_BYTES] = read_at(file, offset)?;
    let mut header = Bytes(&header);
    let signature = header.u32()?;
    let shared = header.shared()?;
    let (name_length, extra) = (header.u16()?, header.u16()?);
    if signature != LOCAL_SIGNATURE || shared != *central || extra != 0 {
        return Err(disagree().into());
    }
    let mut name = vec![0; usize::from(name_length)];
    file.read_exact(&mut name)?;
    if name != entry.name.as_bytes() {
        return Err(disagree().into());
    }
    let header_bytes = u64::try_from(LOCAL_BYTES).map_err(io::Error::other)?;
    [header_bytes, u64::from(name_length), entry.compressed]
        .into_iter()
        .try_fold(offset, u64::checked_add)
        .ok_or_else(|| refuse("the archive is too large"))
}
