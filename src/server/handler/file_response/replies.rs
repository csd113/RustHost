//! Complete HTTP response construction.

use bytes::Bytes;
use hyper::{Response, StatusCode, header};

use crate::server::site::CustomErrorPage;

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
    ) -> Response<BoxBody> {
        html_response(self.status, self.body.clone(), is_head, csp)
    }
}

fn redirect(location: &str, status: u16) -> (hyper::http::response::Builder, BoxBody) {
    let data = Bytes::from(format!("Redirecting to {location}"));
    let builder = Response::builder()
        .status(status)
        .header(header::LOCATION, location)
        .header(header::CONTENT_TYPE, "text/plain; charset=utf-8")
        .header(header::CONTENT_LENGTH, data.len())
        .header("Cache-Control", "no-cache");
    (builder, full_body(data))
}

pub(in crate::server::handler) fn external_redirect_response(
    location: &str,
    status: u16,
) -> std::io::Result<Response<BoxBody>> {
    let (builder, body) = redirect(location, status);
    finalize_response(builder, body, "operator redirect response")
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
    url_path: &str,
) -> Response<BoxBody> {
    let builder = Response::builder()
        .status(status)
        .header(header::CONTENT_TYPE, "text/plain; charset=utf-8")
        .header(header::CONTENT_LENGTH, body.len())
        .header("Cache-Control", cache_control_for("text/plain", url_path));
    build_or_500(builder, full_body(body))
}

pub(in crate::server::handler) fn html_response(
    status: StatusCode,
    body: Bytes,
    is_head: bool,
    csp: &str,
) -> Response<BoxBody> {
    const CT: &str = "text/html; charset=utf-8";
    let builder = Response::builder()
        .status(status)
        .header(header::CONTENT_TYPE, CT)
        .header(header::CONTENT_LENGTH, body.len())
        .header("Cache-Control", cache_control_for(CT, ""));
    let body = if is_head {
        empty_body()
    } else {
        full_body(body)
    };
    build_or_500(security_headers(builder, csp, CT), body)
}

pub(in crate::server::handler) fn redirect_response(location: &str) -> Response<BoxBody> {
    let (builder, body) = redirect(location, StatusCode::MOVED_PERMANENTLY.as_u16());
    build_or_500(builder, body)
}

pub(in crate::server::handler) fn operational_text_response(
    status: StatusCode,
    body: Bytes,
    is_head: bool,
) -> Response<BoxBody> {
    let builder = Response::builder()
        .status(status)
        .header(header::CONTENT_TYPE, "text/plain; charset=utf-8")
        .header(header::CONTENT_LENGTH, body.len())
        .header("Cache-Control", "no-store, no-cache, max-age=0");
    let body = if is_head {
        empty_body()
    } else {
        full_body(body)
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

/// The response for any failure before the body starts. File, favicon and listing
/// failures all end here, so they look the same to a visitor. The log names only
/// the kind: error text can contain a private path.
pub(in crate::server::handler) fn failure_response(
    error: &std::io::Error,
    is_head: bool,
    csp: &str,
    error_503_page: Option<&CustomErrorPage>,
) -> Response<BoxBody> {
    let (status, body) = match error.kind() {
        std::io::ErrorKind::PermissionDenied => (StatusCode::FORBIDDEN, "Forbidden"),
        std::io::ErrorKind::NotFound => (StatusCode::NOT_FOUND, "Not Found"),
        kind => {
            log::error!("A request failed unexpectedly ({kind:?})");
            if let Some(page) = error_503_page {
                return page.response(is_head, csp);
            }
            (StatusCode::INTERNAL_SERVER_ERROR, "Internal Server Error")
        }
    };
    if status != StatusCode::INTERNAL_SERVER_ERROR {
        log::warn!(
            "A file or directory became unavailable ({:?})",
            error.kind()
        );
    }
    text_response(status, body, "")
}

#[cfg(test)]
#[path = "../../../tests/unit/server/handler/file_response/replies.rs"]
mod tests;
