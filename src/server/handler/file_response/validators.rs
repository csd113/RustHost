//! `ETag` and conditional-request validation.

use std::time::{SystemTime, UNIX_EPOCH};

use httpdate::{fmt_http_date, parse_http_date};
use hyper::{Request, Response, StatusCode, header};

use super::replies::build_or_500;
use super::{BoxBody, FileResponseContext, empty_body};

// ─── ETag helpers ────────────────────────────────────────────────────────────

/// Compute a weak `ETag` from file metadata without reading file content.
///
/// Sidecars append their encoding token to the modification time and size.
/// Weak because mtime resolution means two different writes can share a value
/// on some filesystems.  Sufficient for conditional `GET` — prevents unnecessary
/// full transfers on subsequent page loads.
pub(super) fn weak_etag(metadata: &std::fs::Metadata, suffix: Option<&str>) -> String {
    let mtime = metadata
        .modified()
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map_or(0, |d| d.as_nanos());
    let size = metadata.len();
    suffix.map_or_else(
        || format!(r#"W/"{mtime}-{size}""#),
        |token| format!(r#"W/"{mtime}-{size}-{token}""#),
    )
}

pub(super) fn last_modified_header(metadata: &std::fs::Metadata) -> Option<String> {
    http_date(metadata.modified().ok()?)
}

// httpdate panics before the Unix epoch or at year 10000. Omit this
// optional validator when the file's timestamp cannot be represented.
fn http_date(modified: SystemTime) -> Option<String> {
    const YEAR_10000: u64 = 253_402_300_800;
    let seconds = modified.duration_since(UNIX_EPOCH).ok()?.as_secs();
    (seconds < YEAR_10000).then(|| fmt_http_date(modified))
}

/// Return `true` when the client's `If-None-Match` header matches `etag`.
fn client_etag_matches<B>(req: &Request<B>, etag: &str) -> bool {
    req.headers()
        .get(header::IF_NONE_MATCH)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|client_etags| {
            // Promote to a plain `fn` so the compiler can express the
            // `for<'a> fn(&'a str) -> &'a str` bound that a closure cannot.
            fn strip(s: &str) -> &str {
                s.trim().trim_start_matches("W/").trim_matches('"')
            }
            client_etags
                .split(',')
                .map(str::trim)
                .any(|client_etag| strip(client_etag) == strip(etag) || client_etag == "*")
        })
}

pub(super) fn selected_representation_not_modified<B>(
    req: &Request<B>,
    etag: &str,
    metadata: &std::fs::Metadata,
) -> bool {
    if req.headers().contains_key(header::IF_NONE_MATCH) {
        client_etag_matches(req, etag)
    } else {
        client_not_modified_since(req, metadata)
    }
}

fn client_not_modified_since<B>(req: &Request<B>, metadata: &std::fs::Metadata) -> bool {
    let Some(if_modified_since) = req.headers().get(header::IF_MODIFIED_SINCE) else {
        return false;
    };
    let Ok(if_modified_since) = if_modified_since.to_str() else {
        return false;
    };
    let Ok(client_time) = parse_http_date(if_modified_since) else {
        return false;
    };
    let Ok(modified) = metadata.modified() else {
        return false;
    };
    let Some(modified_secs) = modified
        .duration_since(UNIX_EPOCH)
        .ok()
        .map(|duration| duration.as_secs())
    else {
        return false;
    };
    let Some(client_secs) = client_time
        .duration_since(UNIX_EPOCH)
        .ok()
        .map(|duration| duration.as_secs())
    else {
        return false;
    };
    modified_secs <= client_secs
}

pub(super) fn not_modified_response(
    ctx: &FileResponseContext<'_>,
    content_encoding: Option<&str>,
) -> Response<BoxBody> {
    let mut builder = ctx.response_builder(StatusCode::NOT_MODIFIED);
    if let Some(encoding) = content_encoding {
        builder = builder.header(header::CONTENT_ENCODING, encoding);
    }
    build_or_500(builder, empty_body())
}

#[cfg(test)]
#[path = "../../../../tests/unit/server/handler/file_response/validators.rs"]
mod tests;
