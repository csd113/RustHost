//! Security headers and response cache policy.

use std::{borrow::Cow, path::Path};

use hyper::{Request, Response, body::Incoming, header};

use crate::runtime::state::SharedState;

use super::BoxBody;

/// Mutate a completed response to add transport-dependent security headers.
///
/// Called once per request in [`route`] after the full response is built so
/// that *every* response — file, directory listing, error, redirect — receives
/// the same headers regardless of which code path produced it.
///
/// | Header                     | Condition  | Value                                          |
/// |----------------------------|------------|------------------------------------------------|
/// | `Strict-Transport-Security`| HTTPS only | `max-age=31536000; includeSubDomains`          |
/// | `X-Content-Type-Options`   | always     | `nosniff`                                      |
/// | `X-Frame-Options`          | always     | `SAMEORIGIN`                                   |
///
/// This is the single place the transport-independent headers are inserted;
/// [`security_headers`] only handles the content-type-dependent CSP header.
pub(in crate::server::handler) async fn inject_security_headers(
    mut resp: Response<BoxBody>,
    req: &Request<Incoming>,
    is_https: bool,
    csp: &str,
    state: &SharedState,
) -> Response<BoxBody> {
    let is_html = is_html_response(&resp);
    let h = resp.headers_mut();
    if is_https {
        h.insert(
            header::STRICT_TRANSPORT_SECURITY,
            header::HeaderValue::from_static("max-age=31536000; includeSubDomains"),
        );
        if let Some(value) = onion_location_header_value(req, state).await {
            h.insert(header::HeaderName::from_static("onion-location"), value);
        }
    }
    h.insert(
        header::HeaderName::from_static("x-content-type-options"),
        header::HeaderValue::from_static("nosniff"),
    );
    h.insert(
        header::HeaderName::from_static("x-frame-options"),
        header::HeaderValue::from_static("SAMEORIGIN"),
    );
    h.insert(
        header::HeaderName::from_static("referrer-policy"),
        header::HeaderValue::from_static("no-referrer"),
    );
    h.insert(
        header::HeaderName::from_static("permissions-policy"),
        header::HeaderValue::from_static("camera=(), microphone=(), geolocation=()"),
    );
    if is_html && !h.contains_key(header::CONTENT_SECURITY_POLICY) && !csp.is_empty() {
        let safe = sanitize_header_value(csp);
        if let Ok(value) = header::HeaderValue::from_str(safe.as_ref()) {
            h.insert(header::CONTENT_SECURITY_POLICY, value);
        }
    }
    resp
}

async fn onion_location_header_value(
    req: &Request<Incoming>,
    state: &SharedState,
) -> Option<header::HeaderValue> {
    let host = req
        .headers()
        .get(header::HOST)
        .and_then(|value| value.to_str().ok())
        .map_or("", str::trim);
    if host.eq_ignore_ascii_case("") {
        return None;
    }
    if host.split(':').next().is_some_and(|value| {
        value.len() >= ".onion".len()
            && value[value.len() - ".onion".len()..].eq_ignore_ascii_case(".onion")
    }) {
        return None;
    }

    // Clone the (short) onion address rather than holding the read guard across
    // header formatting.
    let onion_address = state.read().await.onion_address.clone()?;
    let path_and_query = req
        .uri()
        .path_and_query()
        .map_or("/", hyper::http::uri::PathAndQuery::as_str);
    let location = format!("http://{onion_address}{path_and_query}");
    let safe_location = sanitize_header_value(&location);
    header::HeaderValue::from_str(safe_location.as_ref()).ok()
}

fn is_html_response(resp: &Response<BoxBody>) -> bool {
    resp.headers()
        .get(header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .is_some_and(|content_type| content_type.starts_with("text/html"))
}

/// Apply response headers that depend on the content type at build time.
///
/// Only the CSP header is set here; the transport-independent security headers
/// (`X-Content-Type-Options`, `X-Frame-Options`, `Referrer-Policy`,
/// `Permissions-Policy`) are added once by [`inject_security_headers`] after the
/// response is built, so they are not inserted twice per response.
pub(super) fn security_headers(
    mut builder: hyper::http::response::Builder,
    csp: &str,
    content_type: &str,
) -> hyper::http::response::Builder {
    // An empty `csp` string is the sentinel value produced by `CspLevel::Off`
    // (see `CspLevel::as_header_value`).  In that case we must not emit any
    // `Content-Security-Policy` header at all — not even a "safe" default —
    // because the operator has explicitly opted out.  Emitting `default-src
    // 'self'` when `csp_level = "off"` blocks external fonts, CDN
    // stylesheets, and inline styles, visibly breaking page formatting.
    if content_type.starts_with("text/html") && !csp.is_empty() {
        let safe = sanitize_header_value(csp);
        builder = builder.header("Content-Security-Policy", safe.as_ref());
    }
    builder
}

pub(super) fn cache_control_for(content_type: &str, path: &str) -> &'static str {
    if content_type.starts_with("text/html") {
        return "no-cache";
    }
    let file_name = Path::new(path)
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("");
    if is_hashed_asset(file_name) {
        "max-age=31536000, immutable"
    } else {
        "no-cache"
    }
}

fn is_hashed_asset(name: &str) -> bool {
    name.split('.')
        .any(|seg| (8..=16).contains(&seg.len()) && seg.chars().all(|c| c.is_ascii_hexdigit()))
}

pub(in crate::server::handler) fn sanitize_header_value(s: &str) -> Cow<'_, str> {
    if s.chars().any(|c| c.is_ascii_control()) {
        Cow::Owned(s.chars().filter(|c| !c.is_ascii_control()).collect())
    } else {
        Cow::Borrowed(s)
    }
}
