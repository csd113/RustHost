//! File-response coordination and body construction.

use std::path::Path;

use bytes::Bytes;
use futures::TryStreamExt as _;
use http_body_util::{BodyExt as _, Full, StreamBody};
use hyper::{Request, Response, StatusCode, header};
use tokio::io::{AsyncReadExt as _, AsyncSeekExt as _};
use tokio_util::io::ReaderStream;

use super::super::mime;

use self::compression::{encoding_header, stream_body};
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
    etag: String,
    last_modified: Option<String>,
}

impl<'a> FileResponseContext<'a> {
    fn new(
        request: &FileRequest<'a>,
        content_type: &'a str,
        path_str: &'a str,
        metadata: &std::fs::Metadata,
        suffix: Option<&str>,
    ) -> Self {
        Self {
            content_type,
            path_str,
            is_head: request.is_head,
            csp: request.csp,
            etag: weak_etag(metadata, suffix),
            last_modified: last_modified_header(metadata),
        }
    }

    fn response_builder(&self, status: StatusCode) -> hyper::http::response::Builder {
        let mut builder = Response::builder()
            .status(status)
            .header(header::ETAG, &self.etag)
            .header(header::VARY, "Accept-Encoding")
            .header(
                header::CACHE_CONTROL,
                cache_control_for(self.content_type, self.path_str),
            );
        if let Some(last_modified) = &self.last_modified {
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
    let (file, metadata) = open_regular_file(abs_path, ctx).await?;
    if !accepted_encodings(ctx.req).any(|encoding| encoding == Encoding::Identity) {
        return not_acceptable();
    }
    let length = metadata.len();
    let content_type = file_content_type(abs_path);
    let response = FileResponseContext::new(ctx, content_type, url_path, &metadata, None);
    if selected_representation_not_modified(ctx.req, &response.etag, &metadata) {
        let builder = response.response_builder(StatusCode::NOT_MODIFIED);
        let builder = security_headers(builder, ctx.csp, content_type);
        return finalize_response(builder, empty_body(), "favicon 304 response");
    }

    let builder = response
        .response_builder(StatusCode::OK)
        .header(header::CONTENT_TYPE, content_type)
        .header(header::CONTENT_LENGTH, length);
    let builder = security_headers(builder, ctx.csp, content_type);
    let body = if ctx.is_head {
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
    request: &FileRequest<'_>,
) -> std::io::Result<(tokio::fs::File, std::fs::Metadata)> {
    let path = path.to_owned();
    let managed = request.managed;
    let standalone = (!managed).then(|| request.canonical_root.to_owned());
    let (file, metadata) = tokio::task::spawn_blocking(move || {
        // Covers ordinary files, configured icons and compressed sidecars.
        if let Some(root) = standalone
            && !path.parent().is_some_and(|dir| {
                crate::platform::storage::managed::standalone_directory(&root, dir)
            })
        {
            return Err(std::io::ErrorKind::PermissionDenied.into());
        }
        crate::platform::storage::files::open_regular(&path, managed)
    })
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

fn file_content_type(path: &Path) -> &'static str {
    mime::for_extension(path.extension().and_then(|ext| ext.to_str()).unwrap_or(""))
}

/// Serve a file, honoring conditional requests, ranges, and compression.
pub(super) async fn serve_file(
    abs_path: &std::path::Path,
    ctx: &FileRequest<'_>,
) -> std::result::Result<Response<BoxBody>, std::io::Error> {
    let (file, metadata) = open_regular_file(abs_path, ctx).await?;

    let file_len = metadata.len();
    let content_type = file_content_type(abs_path);
    let compressible = is_compressible_content_type(content_type);
    let mut accepted = accepted_encodings(ctx.req);
    let mut live = None;
    let (preferred_encoding, sidecar) = loop {
        match accepted.next() {
            Some(Encoding::Identity) => {
                // Never substitute identity if the visitor has excluded it.
                let encoding = live
                    .filter(|_| compression::available())
                    .unwrap_or(Encoding::Identity);
                break (encoding, None);
            }
            Some(encoding) if compressible => {
                if let Some(variant) =
                    open_precompressed_variant(abs_path, &metadata, encoding, ctx).await
                {
                    break (encoding, Some(variant));
                }
                // Prefer any acceptable fresh sidecar over live compression.
                if file_len >= MIN_COMPRESS_BYTES {
                    live.get_or_insert(encoding);
                }
            }
            Some(_) => {}
            None => match live {
                Some(encoding) => break (encoding, None),
                None => return not_acceptable(),
            },
        }
    };

    // ── Conditional request ──────────────────────────────────────────────────
    let (selected, suffix) = sidecar.as_ref().map_or((&metadata, None), |variant| {
        (&variant.metadata, Some(variant.encoding_token))
    });
    let response_ctx = FileResponseContext::new(
        ctx,
        content_type,
        abs_path.to_str().unwrap_or(""),
        selected,
        suffix,
    );
    if selected_representation_not_modified(ctx.req, &response_ctx.etag, selected) {
        return Ok(not_modified_response(
            &response_ctx,
            encoding_header(preferred_encoding),
        ));
    }
    if let Some(variant) = sidecar {
        return build_precompressed_response(variant, &response_ctx);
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
    build_full_response(preferred_encoding, file, file_len, &response_ctx)
}

fn build_full_response(
    encoding: Encoding,
    file: tokio::fs::File,
    file_len: u64,
    ctx: &FileResponseContext<'_>,
) -> std::result::Result<Response<BoxBody>, std::io::Error> {
    let content_encoding = encoding_header(encoding);
    let body = if ctx.is_head {
        empty_body()
    } else {
        stream_body(file, file_len, encoding)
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
