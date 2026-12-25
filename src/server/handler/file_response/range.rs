//! Byte-range parsing and partial-content responses.

use hyper::{Method, Request, Response, StatusCode, header};

use super::FileResponseContext;
use super::compression::stream_body;
use super::encoding::Encoding;
use super::headers::{cache_control_for, security_headers};
use super::replies::finalize_response;
use super::{BoxBody, empty_body};

// ─── Range request parsing ───────────────────────────────────────────────────

/// A parsed byte range from `Range: bytes=<start>-<end>`.
#[derive(Debug, Clone, Copy)]
pub(super) struct ByteRange {
    start: u64,
    end: u64, // inclusive
}

impl ByteRange {
    pub(super) const fn start(self) -> u64 {
        self.start
    }

    pub(super) const fn len(self) -> u64 {
        self.end.saturating_sub(self.start).saturating_add(1)
    }

    /// The `Content-Range` header.
    pub(super) fn describe(self, file_len: u64) -> String {
        format!("bytes {}-{}/{file_len}", self.start, self.end)
    }
}

/// Parse `Range: bytes=N-M` from the request.
///
/// - `None` — no `Range` header present; serve the full file.
/// - `Some(Ok(range))` — valid single range.
/// - `Some(Err(()))` — invalid / out-of-bounds / multi-range; respond with 416.
pub(super) fn parse_range<B>(
    req: &Request<B>,
    file_len: u64,
) -> Option<std::result::Result<ByteRange, ()>> {
    // Metadata-derived validators are weak: we cannot safely establish that
    // a resumed download still has identical bytes. Ignore conditional ranges
    // and send the complete representation, which HTTP explicitly permits.
    if req.method() != Method::GET || req.headers().contains_key(header::IF_RANGE) {
        return None;
    }
    let raw = req.headers().get(header::RANGE)?.to_str().ok()?;
    let bytes = raw.strip_prefix("bytes=")?;

    // Multi-range rejected — not worth the implementation cost.
    if bytes.contains(',') {
        return Some(Err(()));
    }

    let (start_str, end_str) = bytes.split_once('-')?;

    let (start, end) = if start_str.is_empty() {
        // Suffix range: bytes=-N  (last N bytes)
        let suffix: u64 = end_str.parse().ok()?;
        let start = file_len.saturating_sub(suffix);
        (start, file_len.saturating_sub(1))
    } else {
        let start: u64 = start_str.parse().ok()?;
        let end = if end_str.is_empty() {
            file_len.saturating_sub(1)
        } else {
            end_str.parse::<u64>().ok()?.min(file_len.saturating_sub(1))
        };
        (start, end)
    };

    if start > end || end >= file_len {
        return Some(Err(()));
    }
    Some(Ok(ByteRange { start, end }))
}

pub(super) async fn build_range_response(
    mut file: tokio::fs::File,
    range: ByteRange,
    file_len: u64,
    ctx: &FileResponseContext<'_>,
) -> std::result::Result<Response<BoxBody>, std::io::Error> {
    use tokio::io::AsyncSeekExt as _;

    file.seek(std::io::SeekFrom::Start(range.start)).await?;
    let send_len = range.len();
    let body = if ctx.is_head {
        empty_body()
    } else {
        stream_body(file, send_len, Encoding::Identity)
    };

    let mut builder = Response::builder()
        .status(StatusCode::PARTIAL_CONTENT)
        .header("Content-Range", range.describe(file_len))
        .header("Accept-Ranges", "bytes")
        .header("ETag", ctx.etag)
        .header(header::VARY, "Accept-Encoding")
        .header(
            "Cache-Control",
            cache_control_for(ctx.content_type, ctx.path_str),
        )
        .header(header::CONTENT_TYPE, ctx.content_type);
    if let Some(last_modified) = ctx.last_modified {
        builder = builder.header(header::LAST_MODIFIED, last_modified);
    }
    builder = security_headers(builder, ctx.csp, ctx.content_type);
    builder = builder.header(header::CONTENT_LENGTH, send_len);

    finalize_response(builder, body, "range response")
}
