//! Complete HTTP response construction.

use bytes::Bytes;
use hyper::{Response, StatusCode, header};

use crate::runtime::state::SharedMetrics;
use crate::server::site_snapshot::CustomErrorPage;

use super::headers::{cache_control_for, security_headers};
use super::{BoxBody, empty_body, full_body};

// Response::default() is 200 OK, even if a header or status failed to build.
pub(super) fn build_or_500(
    builder: hyper::http::response::Builder,
    body: BoxBody,
) -> Response<BoxBody> {
    builder.body(body).unwrap_or_else(|error| {
        log::error!("Failed to build HTTP response: {error}");
        let mut response = Response::new(empty_body());
        *response.status_mut() = StatusCode::INTERNAL_SERVER_ERROR;
        response
    })
}

impl CustomErrorPage {
    pub(in crate::server::handler) fn response(
        &self,
        is_head: bool,
        csp: &str,
        url_path: &str,
    ) -> Response<BoxBody> {
        let mut builder = Response::builder()
            .status(self.status)
            .header(header::CONTENT_TYPE, "text/html; charset=utf-8")
            .header(header::CONTENT_LENGTH, self.body.len())
            .header(
                "Cache-Control",
                cache_control_for("text/html; charset=utf-8", url_path),
            );
        builder = security_headers(builder, csp, "text/html; charset=utf-8");
        let body = if is_head {
            empty_body()
        } else {
            full_body(self.body.clone())
        };
        build_or_500(builder, body)
    }
}

pub(in crate::server::handler) fn external_redirect_response(
    location: &str,
    status: u16,
    csp: &str,
) -> std::result::Result<Response<BoxBody>, std::io::Error> {
    let data = Bytes::from(format!("Redirecting to {location}"));
    let mut builder = Response::builder()
        .status(status)
        .header(header::LOCATION, location)
        .header(header::CONTENT_TYPE, "text/plain; charset=utf-8")
        .header(header::CONTENT_LENGTH, data.len())
        .header("Cache-Control", "no-cache");
    builder = security_headers(builder, csp, "text/plain");
    finalize_response(builder, full_body(data), "operator redirect response")
}

pub(super) fn finalize_response(
    builder: hyper::http::response::Builder,
    body: BoxBody,
    context: &str,
) -> std::result::Result<Response<BoxBody>, std::io::Error> {
    builder
        .body(body)
        .map_err(|e| std::io::Error::other(format!("failed to build {context}: {e}")))
}

pub(in crate::server::handler) fn text_response(
    status: StatusCode,
    body: &'static str,
    csp: &str,
    url_path: &str,
) -> Response<BoxBody> {
    let mut builder = Response::builder()
        .status(status)
        .header(header::CONTENT_TYPE, "text/plain; charset=utf-8")
        .header(header::CONTENT_LENGTH, body.len())
        .header("Cache-Control", cache_control_for("text/plain", url_path));
    builder = security_headers(builder, csp, "text/plain");
    build_or_500(builder, full_body(body))
}

pub(in crate::server::handler) fn html_response(
    status: StatusCode,
    body: &str,
    suppress: bool,
    csp: &str,
    url_path: &str,
) -> Response<BoxBody> {
    const CT: &str = "text/html; charset=utf-8";
    let mut builder = Response::builder()
        .status(status)
        .header(header::CONTENT_TYPE, CT)
        .header(header::CONTENT_LENGTH, body.len())
        .header("Cache-Control", cache_control_for(CT, url_path));
    builder = security_headers(builder, csp, CT);
    let body = if suppress {
        empty_body()
    } else {
        full_body(Bytes::copy_from_slice(body.as_bytes()))
    };
    build_or_500(builder, body)
}

pub(in crate::server::handler) fn redirect_response(
    location: &str,
    csp: &str,
) -> Response<BoxBody> {
    // Emit security headers on 301 so the .onion address does not leak via
    // Referer when the browser follows the redirect.
    let data = Bytes::from(format!("Redirecting to {location}"));
    let mut builder = Response::builder()
        .status(StatusCode::MOVED_PERMANENTLY)
        .header(header::LOCATION, location)
        .header(header::CONTENT_TYPE, "text/plain; charset=utf-8")
        .header(header::CONTENT_LENGTH, data.len())
        .header("Cache-Control", "no-cache");
    builder = security_headers(builder, csp, "text/plain");
    build_or_500(builder, full_body(data))
}

pub(in crate::server::handler) fn operational_text_response(
    status: StatusCode,
    body: &str,
    is_head: bool,
    csp: &str,
) -> Response<BoxBody> {
    let mut builder = Response::builder()
        .status(status)
        .header(header::CONTENT_TYPE, "text/plain; charset=utf-8")
        .header(header::CONTENT_LENGTH, body.len())
        .header("Cache-Control", "no-store, no-cache, max-age=0");
    builder = security_headers(builder, csp, "text/plain");
    let body = if is_head {
        empty_body()
    } else {
        full_body(Bytes::copy_from_slice(body.as_bytes()))
    };
    build_or_500(builder, body)
}

pub(in crate::server::handler) fn method_not_allowed() -> Response<BoxBody> {
    method_not_allowed_with_allow("GET, HEAD, OPTIONS")
}

pub(in crate::server::handler) fn method_not_allowed_with_allow(
    allow: &'static str,
) -> Response<BoxBody> {
    let builder = Response::builder()
        .status(StatusCode::METHOD_NOT_ALLOWED)
        .header(header::ALLOW, allow)
        .header(header::CONTENT_LENGTH, "0");
    build_or_500(builder, empty_body())
}

pub(in crate::server::handler) fn options_response() -> Response<BoxBody> {
    let builder = Response::builder()
        .status(StatusCode::OK)
        .header(header::ALLOW, "GET, HEAD, OPTIONS")
        .header(header::CONTENT_LENGTH, "0");
    build_or_500(builder, empty_body())
}

pub(super) fn open_error_response(
    abs_path: &std::path::Path,
    e: &std::io::Error,
    metrics: &SharedMetrics,
    csp: &str,
    is_head: bool,
    error_503_page: Option<&CustomErrorPage>,
) -> Response<BoxBody> {
    metrics.add_error();
    match e.kind() {
        std::io::ErrorKind::PermissionDenied => {
            log::warn!("403 Forbidden (permission denied): {}", abs_path.display());
            text_response(StatusCode::FORBIDDEN, "Forbidden", csp, "")
        }
        std::io::ErrorKind::NotFound => {
            log::warn!(
                "404 Not Found (file disappeared after resolve): {}",
                abs_path.display()
            );
            text_response(StatusCode::NOT_FOUND, "Not Found", csp, "")
        }
        _ => {
            log::error!("Unexpected error opening {}: {e}", abs_path.display());
            internal_error_response(csp, is_head, error_503_page)
        }
    }
}

fn internal_error_response(
    csp: &str,
    is_head: bool,
    error_503_page: Option<&CustomErrorPage>,
) -> Response<BoxBody> {
    error_503_page.map_or_else(
        || {
            text_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                "Internal Server Error",
                csp,
                "",
            )
        },
        |page| page.response(is_head, csp, ""),
    )
}

#[cfg(test)]
mod tests {
    use super::{StatusCode, method_not_allowed_with_allow};

    #[test]
    fn invalid_response_headers_cannot_turn_into_success() {
        let response = method_not_allowed_with_allow("GET\r\ninvalid");
        assert_eq!(response.status(), StatusCode::INTERNAL_SERVER_ERROR);
    }
}
