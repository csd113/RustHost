//! Request bodies: read in pieces, or as a form whose files go to the disk.

use std::{sync::Arc, time::Duration};

use bytes::{Bytes, BytesMut};
use http_body_util::BodyExt as _;

use crate::app::files::{FileStore, NewFile, UNKNOWN_MEDIA, Writer};
use crate::plugins::failure::{CallError, Result, code, refuse};

pub type Body = http_body_util::combinators::UnsyncBoxBody<Bytes, hyper::Error>;

// Provisional bounds of one form.
const MAX_TEXT_BYTES: usize = 1024 * 1024;
const MAX_PARTS: usize = 1_000;
const MAX_PART_HEADER_BYTES: usize = 8 * 1024;
const MAX_BOUNDARY_BYTES: usize = 70;
/// An upload has no total time, but it must go on. Provisional.
const UPLOAD_IDLE: Duration = Duration::from_mins(1);

pub struct BodyReader {
    body: Body,
    max: u64,
    left: u64,
    rest: Bytes,
    /// The visitor sent more than the route accepts.
    pub is_too_large: bool,
}

#[derive(Default)]
pub struct Form {
    pub fields: Vec<(String, String)>,
    pub files: Vec<Upload>,
}

pub struct Upload {
    pub field: String,
    pub file_name: String,
    pub media: String,
    pub file: Arc<NewFile>,
}

fn broken(problem: &str) -> CallError {
    refuse(
        code::INVALID_ARGUMENTS,
        format!("the form cannot be read: {problem}"),
    )
}

fn text_too_long() -> CallError {
    refuse(
        code::LIMIT_EXCEEDED,
        "the text fields of a form may have 1 MiB together",
    )
}

impl BodyReader {
    pub const fn new(body: Body, max: u64) -> Self {
        Self {
            body,
            max,
            left: max,
            rest: Bytes::new(),
            is_too_large: false,
        }
    }

    /// The next piece as it arrives, or `None` at the end.
    async fn chunk(&mut self) -> Result<Option<Bytes>> {
        if !self.rest.is_empty() {
            return Ok(Some(std::mem::take(&mut self.rest)));
        }
        loop {
            let next = tokio::time::timeout(UPLOAD_IDLE, self.body.frame()).await;
            let next = next.map_err(|_elapsed| {
                refuse(code::TIMED_OUT, "the visitor sent nothing for a minute")
            })?;
            let Some(frame) = next else {
                return Ok(None);
            };
            let frame = frame.map_err(|_lost| {
                refuse(code::CANCELLED, "the visitor stopped sending the request")
            })?;
            let Ok(data) = frame.into_data() else {
                continue;
            };
            let count = u64::try_from(data.len()).unwrap_or(u64::MAX);
            let Some(left) = self.left.checked_sub(count) else {
                self.is_too_large = true;
                return Err(refuse(
                    code::LIMIT_EXCEEDED,
                    format!(
                        "the request body is larger than {}",
                        rusthost_package::units::format_size(self.max)
                    ),
                ));
            };
            self.left = left;
            if !data.is_empty() {
                return Ok(Some(data));
            }
        }
    }

    /// At most `max` bytes. Empty at the end.
    pub async fn read(&mut self, max: usize) -> Result<Vec<u8>> {
        let Some(mut data) = self.chunk().await? else {
            return Ok(Vec::new());
        };
        let next = data.split_to(max.min(data.len()));
        self.rest = data;
        Ok(next.to_vec())
    }

    /// Read everything as a form of the given content type.
    pub async fn form(&mut self, kind: &FormKind, files: Option<&Arc<FileStore>>) -> Result<Form> {
        match kind {
            FormKind::Encoded => {
                let mut text = Vec::new();
                while let Some(data) = self.chunk().await? {
                    if text.len().saturating_add(data.len()) > MAX_TEXT_BYTES {
                        return Err(text_too_long());
                    }
                    text.extend_from_slice(&data);
                }
                let fields: Vec<_> = parse_query(&text).take(MAX_PARTS + 1).collect();
                if fields.len() > MAX_PARTS {
                    return Err(broken("it has too many fields"));
                }
                Ok(Form {
                    fields,
                    files: Vec::new(),
                })
            }
            FormKind::Multipart(boundary) => {
                let mut parts = Multipart {
                    body: self,
                    delimiter: format!("\r\n--{boundary}").into_bytes(),
                    // The first delimiter has no line before it.
                    buffer: BytesMut::from("\r\n"),
                };
                parts.read(files).await
            }
        }
    }
}

/// Which form a content type announces.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FormKind {
    Encoded,
    Multipart(String),
}

impl FormKind {
    pub fn of(content_type: &str) -> Option<Self> {
        let (kind, params) = content_type.split_once(';').unwrap_or((content_type, ""));
        let kind = kind.trim();
        if kind.eq_ignore_ascii_case("application/x-www-form-urlencoded") {
            return Some(Self::Encoded);
        }
        if !kind.eq_ignore_ascii_case("multipart/form-data") {
            return None;
        }
        let boundary = parameter(params, "boundary")?;
        let is_valid = !boundary.is_empty()
            && boundary.len() <= MAX_BOUNDARY_BYTES
            && boundary.chars().all(|c| c.is_ascii_graphic() || c == ' ');
        is_valid.then_some(Self::Multipart(boundary))
    }
}

/// Names and values of a query or an encoded form.
pub fn parse_query(text: &[u8]) -> impl Iterator<Item = (String, String)> {
    let decode = |part: &[u8]| {
        if !part.contains(&b'+') {
            return percent_encoding::percent_decode(part)
                .decode_utf8_lossy()
                .into_owned();
        }
        let spaces: Vec<u8> = part
            .iter()
            .map(|byte| if *byte == b'+' { b' ' } else { *byte })
            .collect();
        percent_encoding::percent_decode(&spaces)
            .decode_utf8_lossy()
            .into_owned()
    };
    text.split(|byte| *byte == b'&')
        .filter(|pair| !pair.is_empty())
        .map(move |pair| {
            let mut parts = pair.splitn(2, |byte| *byte == b'=');
            let name = parts.next().unwrap_or_default();
            (decode(name), decode(parts.next().unwrap_or_default()))
        })
}

/// A parameter such as `name="value"` of a header.
fn parameter(params: &str, wanted: &str) -> Option<String> {
    let mut rest = params;
    loop {
        rest = rest.trim_start_matches([';', ' ', '\t']);
        let (name, after) = rest.split_once('=')?;
        let (value, after) = if let Some(quoted) = after.strip_prefix('"') {
            read_quoted(quoted)?
        } else {
            let (value, after) = after.split_once(';').unwrap_or((after, ""));
            (value.trim().to_owned(), after)
        };
        if name.trim().eq_ignore_ascii_case(wanted) {
            return Some(value);
        }
        rest = after;
    }
}

/// A quoted value and what follows it. Browsers write a quote in a name as
/// `%22`, others as `\"`.
fn read_quoted(text: &str) -> Option<(String, &str)> {
    let mut value = String::new();
    let mut chars = text.char_indices();
    while let Some((_, c)) = chars.next() {
        match c {
            '"' => return Some((value.replace("%22", "\""), chars.as_str())),
            '\\' if chars.as_str().starts_with(['"', '\\']) => {
                value.extend(chars.next().map(|(_, c)| c));
            }
            c => value.push(c),
        }
    }
    None
}

struct Multipart<'a> {
    body: &'a mut BodyReader,
    /// With the line break before it.
    delimiter: Vec<u8>,
    buffer: BytesMut,
}

/// Where the content of the current part goes.
enum Target {
    Skip,
    Text {
        name: String,
        value: Vec<u8>,
    },
    File {
        upload: Box<(String, String, String)>,
        writer: Writer,
    },
}

impl Multipart<'_> {
    async fn read(&mut self, files: Option<&Arc<FileStore>>) -> Result<Form> {
        let mut form = Form::default();
        let mut text_bytes = 0;
        // Whatever comes before the first part has no meaning.
        self.copy_part(&mut Target::Skip, &mut text_bytes).await?;
        let mut remaining = MAX_PARTS;
        while let Some(headers) = self.next_headers().await? {
            remaining = remaining
                .checked_sub(1)
                .ok_or_else(|| broken("it has too many parts"))?;
            let mut target = start_part(&headers, files).await?;
            self.copy_part(&mut target, &mut text_bytes).await?;
            match target {
                Target::Skip => {}
                Target::Text { name, value } => {
                    let value = String::from_utf8_lossy(&value).into_owned();
                    form.fields.push((name, value));
                }
                Target::File { upload, writer } => {
                    let (field, file_name, media) = *upload;
                    form.files.push(Upload {
                        field,
                        file_name,
                        media,
                        file: Arc::new(writer.finish().await?),
                    });
                }
            }
        }
        Ok(form)
    }

    async fn fill(&mut self) -> Result<()> {
        let data = self
            .body
            .chunk()
            .await?
            .ok_or_else(|| broken("it ends too early"))?;
        self.buffer.extend_from_slice(&data);
        Ok(())
    }

    /// Hand over everything up to the next delimiter, and skip that.
    async fn copy_part(&mut self, target: &mut Target, text_bytes: &mut usize) -> Result<()> {
        loop {
            let found = find(&self.buffer, &self.delimiter);
            // The end of the buffer may be the start of a delimiter.
            let ready = found.unwrap_or_else(|| {
                let kept = self.delimiter.len().saturating_sub(1);
                self.buffer.len().saturating_sub(kept)
            });
            let data = self.buffer.split_to(ready);
            match target {
                Target::Skip => {}
                Target::Text { name: _, value } => {
                    *text_bytes = text_bytes.saturating_add(data.len());
                    if *text_bytes > MAX_TEXT_BYTES {
                        return Err(text_too_long());
                    }
                    value.extend_from_slice(&data);
                }
                Target::File { upload: _, writer } => writer.write(&data).await?,
            }
            if found.is_some() {
                drop(self.buffer.split_to(self.delimiter.len()));
                return Ok(());
            }
            self.fill().await?;
        }
    }

    /// The headers of the next part, or `None` after the last one.
    async fn next_headers(&mut self) -> Result<Option<String>> {
        const END: &[u8] = b"\r\n\r\n";
        // The leading CRLF belongs to the delimiter. Neither it nor the
        // terminating blank line counts towards the header limit.
        const MAX_BLOCK: usize = 2 + MAX_PART_HEADER_BYTES + END.len();
        while self.buffer.len() < 2 {
            self.fill().await?;
        }
        if self.buffer.starts_with(b"--") {
            return Ok(None);
        }
        if !self.buffer.starts_with(b"\r\n") {
            return Err(broken("its boundary is part of its content"));
        }
        let mut from = 0;
        loop {
            // The line break after the delimiter is also the one before an
            // empty list of headers.
            let block = self.buffer.get(..MAX_BLOCK).unwrap_or(&self.buffer);
            if let Some(end) = find(block.get(from..).unwrap_or_default(), END) {
                let headers = self.buffer.split_to(from + end);
                drop(self.buffer.split_to(END.len()));
                // The delimiter of an empty part may start right here.
                return String::from_utf8(headers.to_vec())
                    .map(Some)
                    .map_err(|_error| broken("a part has unreadable headers"));
            }
            if self.buffer.len() >= MAX_BLOCK {
                return Err(broken("a part has too long headers"));
            }
            // Only a partial terminator can cross the next chunk boundary.
            from = self.buffer.len().saturating_sub(END.len() - 1);
            self.fill().await?;
        }
    }
}

async fn start_part(headers: &str, files: Option<&Arc<FileStore>>) -> Result<Target> {
    let header = |wanted: &str| {
        headers.split("\r\n").find_map(|line| {
            let (name, value) = line.split_once(':')?;
            name.trim()
                .eq_ignore_ascii_case(wanted)
                .then(|| value.trim())
        })
    };
    let disposition = header("content-disposition")
        .and_then(|value| value.split_once(';'))
        .filter(|(kind, _)| kind.trim().eq_ignore_ascii_case("form-data"))
        .map(|(_, params)| params)
        .ok_or_else(|| broken("a part has no name"))?;
    let name = parameter(disposition, "name").ok_or_else(|| broken("a part has no name"))?;
    let Some(file_name) = parameter(disposition, "filename") else {
        return Ok(Target::Text {
            name,
            value: Vec::new(),
        });
    };
    // A file field that was left empty.
    if file_name.is_empty() {
        return Ok(Target::Skip);
    }
    let files = files.ok_or_else(|| {
        refuse(
            code::NOT_APPROVED,
            "the operator did not approve files for this application",
        )
    })?;
    let media = header("content-type").unwrap_or(UNKNOWN_MEDIA).to_owned();
    let writer = files.create(&media).await?;
    Ok(Target::File {
        upload: Box::new((name, file_name, media)),
        writer,
    })
}

fn find(buffer: &[u8], wanted: &[u8]) -> Option<usize> {
    let first = wanted.first()?;
    let mut from = 0_usize;
    loop {
        let rest = buffer.get(from..)?;
        let at = from.saturating_add(rest.iter().position(|byte| byte == first)?);
        if buffer.get(at..)?.starts_with(wanted) {
            return Some(at);
        }
        from = at.saturating_add(1);
    }
}

#[cfg(test)]
#[path = "../../tests/unit/app/forms.rs"]
mod tests;
