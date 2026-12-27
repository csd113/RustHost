//! File-response coordination and body construction.

use std::path::Path;

use bytes::Bytes;
use futures::TryStreamExt as _;
use http_body_util::{BodyExt as _, Full, StreamBody};
use hyper::{Request, Response, StatusCode, header};
use tokio::{
    io::{AsyncReadExt as _, AsyncSeekExt as _},
    sync::SemaphorePermit,
};
use tokio_util::io::ReaderStream;

use super::super::mime;

use self::compression::{acquire_live_compression_permit, encoding_header, stream_body};
use self::encoding::{
    Encoding, MIN_COMPRESS_BYTES, accepted_encodings, is_compressible_content_type,
};
use self::headers::{cache_control_for, security_headers};
use self::range::{build_range_response, parse_range};
use self::replies::finalize_response;
use self::sidecar::{PrecompressedVariant, open_precompressed_variant};
use self::validators::{
    last_modified_header, not_modified_response, selected_representation_not_modified, weak_etag,
};

mod compression;
mod encoding;
mod headers;
mod range;
mod replies;
mod sidecar;
mod validators;

pub(super) use self::headers::{inject_security_headers, sanitize_header_value};
pub(super) use self::replies::{
    external_redirect_response, failure_response, html_response, method_not_allowed,
    method_not_allowed_with_allow, operational_text_response, options_response, redirect_response,
    text_response,
};

pub(super) type BoxBody = http_body_util::combinators::BoxBody<Bytes, std::io::Error>;
const IDENTITY_STREAM_CHUNK_BYTES: usize = 128 * 1024;

pub(super) fn full_body(data: impl Into<Bytes>) -> BoxBody {
    Full::new(data.into()).map_err(|e| match e {}).boxed()
}

pub(super) fn empty_body() -> BoxBody {
    full_body(Bytes::new())
}

fn reader_body<R>(reader: R) -> BoxBody
where
    R: tokio::io::AsyncRead + Send + Sync + 'static,
{
    StreamBody::new(ReaderStream::new(reader).map_ok(hyper::body::Frame::data)).boxed()
}

fn identity_reader_body<R>(reader: R) -> BoxBody
where
    R: tokio::io::AsyncRead + Send + Sync + 'static,
{
    StreamBody::new(
        ReaderStream::with_capacity(reader, IDENTITY_STREAM_CHUNK_BYTES)
            .map_ok(hyper::body::Frame::data),
    )
    .boxed()
}

/// Both file paths open a fresh handle. Seeking to its initial position
/// would send an otherwise unnecessary job to the blocking pool.
async fn file_slice(
    mut file: tokio::fs::File,
    start: u64,
    length: u64,
) -> std::io::Result<BoxBody> {
    if start != 0 {
        file.seek(std::io::SeekFrom::Start(start)).await?;
    }
    Ok(identity_reader_body(file.take(length)))
}

/// Complete a response with a stored file, or the part of it that was asked for.
/// Such a file never changes, so ranges always fit together.
pub(super) async fn stored_file_response(
    mut response: Response<BoxBody>,
    file: tokio::fs::File,
    size: u64,
    req: &Request<()>,
) -> std::io::Result<Response<BoxBody>> {
    let headers = response.headers_mut();
    headers.insert(
        header::ACCEPT_RANGES,
        header::HeaderValue::from_static("bytes"),
    );
    let range = if response.status() == StatusCode::OK {
        parse_range(req, size)
    } else {
        None
    };
    let (start, length, described) = match range {
        None => (0, size, None),
        Some(Ok(range)) => {
            *response.status_mut() = StatusCode::PARTIAL_CONTENT;
            (range.start(), range.len(), Some(range.describe(size)))
        }
        Some(Err(())) => {
            *response.status_mut() = StatusCode::RANGE_NOT_SATISFIABLE;
            (0, 0, Some(format!("bytes */{size}")))
        }
    };
    let headers = response.headers_mut();
    headers.insert(header::CONTENT_LENGTH, length.into());
    if let Some(value) = described.and_then(|text| text.parse().ok()) {
        headers.insert(header::CONTENT_RANGE, value);
    }
    if *req.method() != hyper::Method::HEAD && length > 0 {
        *response.body_mut() = file_slice(file, start, length).await?;
    }
    Ok(response)
}

struct FileResponseContext<'a> {
    content_type: &'a str,
    path_str: &'a str,
    is_head: bool,
    csp: &'a str,
    etag: &'a str,
    last_modified: Option<&'a str>,
}

impl FileResponseContext<'_> {
    fn response_builder(&self, status: StatusCode) -> hyper::http::response::Builder {
        let mut builder = Response::builder()
            .status(status)
            .header(header::ETAG, self.etag)
            .header(header::VARY, "Accept-Encoding")
            .header(
                header::CACHE_CONTROL,
                cache_control_for(self.content_type, self.path_str),
            );
        if let Some(last_modified) = self.last_modified {
            builder = builder.header(header::LAST_MODIFIED, last_modified);
        }
        builder
    }
}

fn not_acceptable() -> std::io::Result<Response<BoxBody>> {
    finalize_response(
        Response::builder()
            .status(StatusCode::NOT_ACCEPTABLE)
            .header(header::VARY, "Accept-Encoding")
            .header(header::CONTENT_LENGTH, 0),
        empty_body(),
        "no acceptable file encoding",
    )
}

pub(super) async fn serve_favicon(
    abs_path: &Path,
    ctx: &FileRequest<'_>,
    url_path: &str,
) -> std::result::Result<Response<BoxBody>, std::io::Error> {
    let (file, metadata) = open_regular_file(abs_path, ctx.managed).await?;
    let (req, is_head, csp) = (ctx.req, ctx.is_head, ctx.csp);
    if !accepted_encodings(req).any(|encoding| encoding == Encoding::Identity) {
        return not_acceptable();
    }
    let length = metadata.len();
    let extension = abs_path
        .extension()
        .and_then(|ext| ext.to_str())
        .unwrap_or("");
    let content_type = mime::for_extension(extension);
    let cache_control = cache_control_for(content_type, url_path);
    let etag = weak_etag(&metadata, None);
    let last_modified = last_modified_header(&metadata);

    // Favicons are re-requested on nearly every page load; honour conditional
    // requests so a cached copy is revalidated with a cheap 304.
    if selected_representation_not_modified(req, &etag, &metadata) {
        let mut builder = Response::builder()
            .status(StatusCode::NOT_MODIFIED)
            .header(header::VARY, "Accept-Encoding")
            .header("ETag", &etag)
            .header("Cache-Control", cache_control);
        if let Some(last_modified) = last_modified.as_deref() {
            builder = builder.header(header::LAST_MODIFIED, last_modified);
        }
        builder = security_headers(builder, csp, content_type);
        return finalize_response(builder, empty_body(), "favicon 304 response");
    }

    let mut builder = Response::builder()
        .status(StatusCode::OK)
        .header(header::VARY, "Accept-Encoding")
        .header(header::CONTENT_TYPE, content_type)
        .header(header::CONTENT_LENGTH, length)
        .header("Cache-Control", cache_control)
        .header("ETag", &etag);
    if let Some(last_modified) = last_modified.as_deref() {
        builder = builder.header(header::LAST_MODIFIED, last_modified);
    }
    builder = security_headers(builder, csp, content_type);
    let body = if is_head {
        empty_body()
    } else {
        identity_reader_body(file.take(length))
    };
    finalize_response(builder, body, "favicon response")
}

// ─── File serving ─────────────────────────────────────────────────────────────

/// Open only regular files. On Unix, `O_NONBLOCK` prevents a FIFO replacement
/// from pinning a filesystem worker; `O_NOFOLLOW` rejects a replaced leaf symlink.
/// Ancestor-directory replacement still requires platform-specific containment.
///
/// Returns the open handle together with its metadata so callers do not need a
/// second (blocking-pool) `fstat` on the same descriptor.
async fn open_regular_file(
    path: &Path,
    managed: bool,
) -> std::io::Result<(tokio::fs::File, std::fs::Metadata)> {
    let path = path.to_owned();
    let (file, metadata) =
        tokio::task::spawn_blocking(move || crate::storage::files::open_regular(&path, managed))
            .await
            .map_err(std::io::Error::other)??;
    Ok((tokio::fs::File::from_std(file), metadata))
}

pub(super) struct FileRequest<'a> {
    pub(super) req: &'a Request<()>,
    pub(super) is_head: bool,
    pub(super) managed: bool,
    pub(super) canonical_root: &'a Path,
    pub(super) csp: &'a str,
}

/// Serve a file, honoring conditional requests, ranges, and compression.
pub(super) async fn serve_file(
    abs_path: &std::path::Path,
    ctx: &FileRequest<'_>,
) -> std::result::Result<Response<BoxBody>, std::io::Error> {
    let (file, metadata) = open_regular_file(abs_path, ctx.managed).await?;

    let file_len = metadata.len();
    let ext = abs_path.extension().and_then(|e| e.to_str()).unwrap_or("");
    let content_type = mime::for_extension(ext);
    let path_str = abs_path.to_str().unwrap_or("");
    let etag = weak_etag(&metadata, None);
    let last_modified = last_modified_header(&metadata);
    let response_ctx = FileResponseContext {
        content_type,
        path_str,
        is_head: ctx.is_head,
        csp: ctx.csp,
        etag: &etag,
        last_modified: last_modified.as_deref(),
    };

    let compressible = is_compressible_content_type(content_type);
    let mut accepted = accepted_encodings(ctx.req);
    let preferred_encoding = loop {
        let Some(encoding) = accepted.next() else {
            return not_acceptable();
        };
        if encoding == Encoding::Identity {
            break encoding;
        }
        if !compressible {
            continue;
        }
        if let Some(sidecar) = open_precompressed_variant(abs_path, &metadata, encoding, ctx).await
        {
            return respond_with_sidecar(sidecar, ctx, &response_ctx);
        }
        if file_len >= MIN_COMPRESS_BYTES {
            break encoding;
        }
        // Small files have no live compression. Try the next acceptable
        // representation, which may have a fresh sidecar of its own.
    };

    // ── Conditional request ──────────────────────────────────────────────────
    if selected_representation_not_modified(ctx.req, &etag, &metadata) {
        return Ok(not_modified_response(
            &response_ctx,
            encoding_header(preferred_encoding),
        ));
    }

    // ── Range request ────────────────────────────────────────────────────────
    if preferred_encoding == Encoding::Identity
        && let Some(range_result) = parse_range(ctx.req, file_len)
    {
        return if let Ok(range) = range_result {
            build_range_response(file, range, file_len, &response_ctx).await
        } else {
            finalize_response(
                Response::builder()
                    .status(StatusCode::RANGE_NOT_SATISFIABLE)
                    .header("Content-Range", format!("bytes */{file_len}")),
                empty_body(),
                "range not satisfiable response",
            )
        };
    }

    // ── Full-file response ────────────────────────────────────────────────────
    let live_permit = acquire_live_compression_permit(ctx.is_head, preferred_encoding).await?;
    build_full_response(
        preferred_encoding,
        file,
        file_len,
        &response_ctx,
        live_permit,
    )
}

fn respond_with_sidecar(
    sidecar: PrecompressedVariant,
    request: &FileRequest<'_>,
    base: &FileResponseContext<'_>,
) -> std::io::Result<Response<BoxBody>> {
    let etag = weak_etag(&sidecar.metadata, Some(sidecar.encoding_token));
    let last_modified = last_modified_header(&sidecar.metadata);
    let ctx = FileResponseContext {
        etag: &etag,
        last_modified: last_modified.as_deref(),
        ..*base
    };
    if selected_representation_not_modified(request.req, &etag, &sidecar.metadata) {
        return Ok(not_modified_response(&ctx, Some(sidecar.content_encoding)));
    }
    build_precompressed_response(sidecar, &ctx)
}

fn build_full_response(
    encoding: Encoding,
    file: tokio::fs::File,
    file_len: u64,
    ctx: &FileResponseContext<'_>,
    live_permit: Option<SemaphorePermit<'static>>,
) -> std::result::Result<Response<BoxBody>, std::io::Error> {
    let content_encoding = encoding_header(encoding);
    let body = if ctx.is_head {
        empty_body()
    } else {
        let body = stream_body(file, file_len, encoding);
        match live_permit {
            // Hold the permit until the body finishes or the client disconnects.
            Some(permit) => body
                .map_frame(move |frame| {
                    let _ = &permit;
                    frame
                })
                .boxed(),
            None => body,
        }
    };

    let mut builder = ctx
        .response_builder(StatusCode::OK)
        .header(header::CONTENT_TYPE, ctx.content_type);
    if content_encoding.is_none() {
        builder = builder.header("Accept-Ranges", "bytes");
    }
    builder = security_headers(builder, ctx.csp, ctx.content_type);
    if let Some(enc) = content_encoding {
        builder = builder.header("Content-Encoding", enc);
    } else {
        builder = builder.header(header::CONTENT_LENGTH, file_len);
    }

    finalize_response(builder, body, "file response")
}

fn build_precompressed_response(
    variant: PrecompressedVariant,
    ctx: &FileResponseContext<'_>,
) -> std::result::Result<Response<BoxBody>, std::io::Error> {
    let content_length = variant.metadata.len();
    let body = if ctx.is_head {
        empty_body()
    } else {
        identity_reader_body(variant.file.take(content_length))
    };

    let builder = ctx
        .response_builder(StatusCode::OK)
        .header(header::CONTENT_TYPE, ctx.content_type)
        .header(header::CONTENT_ENCODING, variant.content_encoding)
        .header(header::CONTENT_LENGTH, content_length);
    let builder = security_headers(builder, ctx.csp, ctx.content_type);
    finalize_response(builder, body, "precompressed response")
}
