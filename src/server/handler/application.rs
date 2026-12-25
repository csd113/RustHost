//! Requests to the routes of an application.

use std::{
    pin::Pin,
    sync::{Arc, Mutex, PoisonError},
    task::{Context, Poll},
    time::Duration,
};

use bytes::Bytes;
use http_body_util::BodyExt as _;
use hyper::{
    Method, Request, Response, StatusCode,
    body::{Body as _, Frame, SizeHint},
    header,
};
use rusthost_package::manifest::routes::{RouteMatch, find_route, path_segments};

use super::{
    file_response::{
        BoxBody, empty_body, full_body, method_not_allowed_with_allow, stored_file_response,
        text_response,
    },
    routes::RouteConfig,
};
use crate::app::{
    App,
    forms::Body,
    requests::{Content, Matched, Refusal},
};

/// What a visitor can do after `503` when all places are taken.
const RETRY_AFTER_SECS: u32 = 5;
/// Computing sends and receives nothing. The application's own limits end it,
/// so the connection must not look idle meanwhile.
const KEEP_ALIVE: Duration = Duration::from_secs(1);

// Browsers send all of a form before they look at the answer. Closing the
// connection in the middle would show them no answer at all.
const MAX_DISCARDED: usize = 16 * 1024 * 1024;
const DISCARD_TIME: Duration = Duration::from_secs(2);

/// A request body that is taken back when the handler has ended.
#[derive(Clone)]
struct Lent(Arc<Mutex<Body>>);

impl Lent {
    fn body(&self) -> std::sync::MutexGuard<'_, Body> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Read what the handler left, within bounds.
    async fn discard(mut self) {
        let rest = async {
            let mut count = 0_usize;
            while count < MAX_DISCARDED
                && !self.is_end_stream()
                && let Some(Ok(frame)) = self.frame().await
            {
                count = count.saturating_add(frame.data_ref().map_or(0, Bytes::len));
            }
        };
        if tokio::time::timeout(DISCARD_TIME, rest).await.is_err() {
            log::debug!("A visitor went on sending a request that was answered");
        }
    }
}

impl hyper::body::Body for Lent {
    type Data = Bytes;
    type Error = hyper::Error;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, hyper::Error>>> {
        Pin::new(&mut *self.body()).poll_frame(cx)
    }

    fn is_end_stream(&self) -> bool {
        self.body().is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        self.body().size_hint()
    }
}

/// Answer a request that belongs to a route. Hands the body back if none does.
pub(super) async fn route_app(
    app: &Arc<App>,
    req: &Request<()>,
    body: Body,
    cfg: &RouteConfig,
) -> std::io::Result<Option<Response<BoxBody>>> {
    let Some(path) = path_segments(req.uri().path()) else {
        return Ok(None);
    };
    let is_read = matches!(*req.method(), Method::GET | Method::HEAD);
    let (route, params) = match find_route(&app.manifest.routes, req.method().as_str(), &path) {
        RouteMatch::Found { route, params } => (route.clone(), params),
        // A public file can have the same path.
        RouteMatch::OtherMethods(_) if is_read => return Ok(None),
        RouteMatch::OtherMethods(methods) => return Ok(Some(allow(req.method(), &methods))),
        RouteMatch::None => return Ok(None),
    };
    let request = Matched {
        route,
        params,
        // The body is left out below, so the handler needs only one of them.
        method: if *req.method() == Method::HEAD {
            Method::GET
        } else {
            req.method().clone()
        },
        path: req.uri().path().to_owned(),
        query: req.uri().query().unwrap_or_default().to_owned(),
        headers: req.headers().clone(),
        is_https: cfg.flags.is_https,
        visitor_key: cfg.visitor.to_string(),
    };
    let body = Lent(Arc::new(Mutex::new(body)));
    let mut answer = std::pin::pin!(app.answer(request, body.clone().boxed_unsync()));
    let answer = loop {
        tokio::select! {
            answer = &mut answer => break answer,
            () = tokio::time::sleep(KEEP_ALIVE) => cfg.keep_connection(),
        }
    };
    body.discard().await;
    let answer = match answer {
        Ok(answer) => answer,
        Err(refusal) => return Ok(Some(refuse(refusal, cfg))),
    };
    let omits_body = *req.method() == Method::HEAD;
    let has_content = !matches!(
        answer.status,
        StatusCode::NO_CONTENT | StatusCode::NOT_MODIFIED
    );
    let mut response = Response::new(empty_body());
    *response.status_mut() = answer.status;
    *response.headers_mut() = answer.headers;
    match answer.content {
        Content::Bytes(bytes) if has_content => {
            response
                .headers_mut()
                .insert(header::CONTENT_LENGTH, bytes.len().into());
            if !omits_body {
                *response.body_mut() = full_body(bytes);
            }
        }
        Content::File(file, stored) if has_content => {
            response = stored_file_response(response, file, stored.size, req).await?;
        }
        Content::Empty if has_content => {
            response
                .headers_mut()
                .insert(header::CONTENT_LENGTH, 0_u32.into());
        }
        _ => {}
    }
    Ok(Some(response))
}

/// For a path whose routes do not accept the method.
fn allow(method: &Method, methods: &[&str]) -> Response<BoxBody> {
    let mut allowed = methods.join(", ");
    if methods.contains(&"GET") {
        allowed.push_str(", HEAD");
    }
    allowed.push_str(", OPTIONS");
    let mut response = method_not_allowed_with_allow("OPTIONS");
    if *method == Method::OPTIONS {
        *response.status_mut() = StatusCode::OK;
    }
    if let Ok(allowed) = allowed.parse() {
        response.headers_mut().insert(header::ALLOW, allowed);
    }
    response
}

/// Visitors learn no reason. The operator finds it in the application's log.
fn refuse(refusal: Refusal, cfg: &RouteConfig) -> Response<BoxBody> {
    let (status, text) = match refusal {
        Refusal::Forbidden => (StatusCode::FORBIDDEN, "Forbidden"),
        Refusal::TooLarge => (StatusCode::PAYLOAD_TOO_LARGE, "Payload Too Large"),
        Refusal::Busy => return unavailable(cfg),
        Refusal::Failed => (StatusCode::INTERNAL_SERVER_ERROR, "Internal Server Error"),
    };
    no_store(text_response(status, text, &cfg.csp, ""))
}

pub(super) fn unavailable(cfg: &RouteConfig) -> Response<BoxBody> {
    let mut response = no_store(text_response(
        StatusCode::SERVICE_UNAVAILABLE,
        "Service Unavailable",
        &cfg.csp,
        "",
    ));
    response
        .headers_mut()
        .insert(header::RETRY_AFTER, RETRY_AFTER_SECS.into());
    response
}

fn no_store(mut response: Response<BoxBody>) -> Response<BoxBody> {
    response.headers_mut().insert(
        header::CACHE_CONTROL,
        header::HeaderValue::from_static("no-store"),
    );
    response
}
