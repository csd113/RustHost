//! One request to a route: checks, the run of the handler, and its answer.
//!
//! The run is a task of its own. If the visitor leaves, it is cancelled and
//! still cleans up after itself; its place is free only after that.

use std::{sync::Arc, time::Duration};

use bytes::Bytes;
use hyper::{HeaderMap, Method, StatusCode, header};
use rusthost_package::manifest::routes::Route;
use tokio_util::sync::CancellationToken;

use super::{
    App,
    files::{self, Stored},
    forms::{Body, BodyReader, FormKind, parse_query},
    jobs::cancelled,
    limits::AppLimit,
    runtime::{Call, Failure, GuestRequest, RequestBody},
    sessions::{Origin, TOKEN_FIELD, Visitor, check_origin, is_reserved_cookie, own_cookies},
};
use crate::plugins::failure::{CallError, Result, code, failed};

/// How long a request waits for a free place. Provisional.
const BUSY_WAIT: Duration = Duration::from_secs(1);
const MAX_RESPONSE_BYTES: usize = 16 * 1024 * 1024;
const MAX_RESPONSE_HEADERS: usize = 100;
const MAX_HEADER_BYTES: usize = 32 * 1024;

/// Headers that say who the visitor is, or that belong to the connection.
const HIDDEN_HEADERS: [&str; 16] = [
    "cookie",
    "forwarded",
    "via",
    "x-real-ip",
    "x-client-ip",
    "x-cluster-client-ip",
    "true-client-ip",
    "cf-connecting-ip",
    "fastly-client-ip",
    "connection",
    "keep-alive",
    "transfer-encoding",
    "te",
    "trailer",
    "upgrade",
    "expect",
];
/// Headers that only the server can set correctly.
const SERVER_HEADERS: [&str; 11] = [
    "connection",
    "keep-alive",
    "transfer-encoding",
    "content-length",
    "content-range",
    "accept-ranges",
    "te",
    "trailer",
    "upgrade",
    "date",
    "server",
];

/// A request that matched a route.
pub struct Matched {
    pub route: Route,
    pub params: Vec<(String, String)>,
    pub method: Method,
    pub path: String,
    pub query: String,
    pub headers: HeaderMap,
    pub is_https: bool,
    /// Stands for the visitor's address.
    pub visitor_key: String,
}

pub enum Content {
    Empty,
    Bytes(Bytes),
    File(tokio::fs::File, Stored),
}

pub struct Answer {
    pub status: StatusCode,
    pub headers: HeaderMap,
    pub content: Content,
}

/// Why there is no answer of the application. The visitor learns only the
/// status.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refusal {
    /// A request from another site.
    Forbidden,
    TooLarge,
    /// All places are taken, or it took too long.
    Busy,
    Failed,
}

/// Cancels the run if the visitor leaves before it ends.
struct Leaving(Option<CancellationToken>);

impl Drop for Leaving {
    fn drop(&mut self) {
        if let Some(cancel) = &self.0 {
            cancel.cancel();
        }
    }
}

impl App {
    /// Answer a request with the handler.
    pub async fn answer(
        self: &Arc<Self>,
        request: Matched,
        body: Body,
    ) -> std::result::Result<Answer, Refusal> {
        let max_body = request
            .route
            .max_body
            .min(self.values.limit(AppLimit::MaxUpload));
        let announced = request
            .headers
            .get(header::CONTENT_LENGTH)
            .and_then(|value| value.to_str().ok()?.parse::<u64>().ok());
        if announced.is_some_and(|length| length > max_body) {
            return Err(Refusal::TooLarge);
        }
        let place = tokio::time::timeout(BUSY_WAIT, Arc::clone(&self.requests).acquire_owned());
        let Ok(Ok(place)) = place.await else {
            return Err(Refusal::Busy);
        };
        self.check_required().map_err(|_lost| Refusal::Busy)?;
        let cancel = self.stopping.child_token();
        let mut leaving = Leaving(Some(cancel.clone()));
        let app = Arc::clone(self);
        let run = self.tracker.spawn(async move {
            let answer = app
                .run_handler(request, BodyReader::new(body, max_body), cancel)
                .await;
            drop(place);
            answer
        });
        let answer = run.await;
        leaving.0 = None;
        answer.unwrap_or_else(|error| {
            log::error!("A request to the application failed: {error}");
            Err(Refusal::Failed)
        })
    }

    async fn run_handler(
        self: Arc<Self>,
        request: Matched,
        reader: BodyReader,
        cancel: CancellationToken,
    ) -> std::result::Result<Answer, Refusal> {
        let visitor = Visitor::new(
            &request.headers,
            request.is_https,
            request.visitor_key.clone(),
        );
        let kind = request
            .headers
            .get(header::CONTENT_TYPE)
            .and_then(|value| value.to_str().ok())
            .and_then(FormKind::of);
        let mut body = RequestBody {
            reader,
            kind,
            form: None,
        };
        let origin = if request.route.cross_origin {
            Origin::Trusted
        } else {
            check_origin(&request.method, &request.headers, &visitor)
        };
        let is_allowed = match origin {
            Origin::Trusted => true,
            Origin::Foreign => false,
            Origin::NeedsToken => self
                .has_token(&visitor, &mut body, &cancel)
                .await
                .map_err(|error| self.refuse_body(&request.route, &body, &error))?,
        };
        if !is_allowed {
            return Err(Refusal::Forbidden);
        }
        let name = request.route.name.clone();
        let call = Call::new(Some(Arc::clone(&self)), Some(visitor), cancel);
        let Ok(dynamic) = self.dynamic() else {
            return Err(Refusal::Failed);
        };
        let ended = dynamic
            .program
            .request(call, self.budget(), body, to_guest(request))
            .await;
        let call = ended.call;
        let answer = match ended.result {
            Ok(Ok(response)) => self.finish(call.visitor.as_ref(), response).await,
            Ok(Err(error)) if call.body_too_large => {
                log::debug!("A request body was too large: {}", error.message);
                Err(Refusal::TooLarge)
            }
            Ok(Err(error)) => {
                self.report(&name, &format!("{}: {}", error.code, error.message));
                Err(Refusal::Failed)
            }
            Err(failure) => {
                self.report(&name, &failure.to_string());
                Err(match failure {
                    Failure::HandlerTime | Failure::TotalTime | Failure::Cancelled => Refusal::Busy,
                    Failure::Memory | Failure::Trapped(_) => Refusal::Failed,
                })
            }
        };
        self.clean_up(call).await;
        answer
    }

    /// Say in the application's log what the visitor is not told.
    fn report(&self, route: &str, reason: &str) {
        self.log.write(&format!("Route {route} failed: {reason}"));
        log::warn!("A request to the application failed; runtime/logs/app.log says why");
    }

    fn refuse_body(&self, route: &Route, body: &RequestBody, error: &CallError) -> Refusal {
        if body.reader.is_too_large {
            return Refusal::TooLarge;
        }
        self.report(&route.name, &error.message);
        if error.code == code::INVALID_ARGUMENTS {
            Refusal::Forbidden
        } else {
            Refusal::Failed
        }
    }

    /// Read a form to find the token in it. The handler gets the same form.
    async fn has_token(
        &self,
        visitor: &Visitor,
        body: &mut RequestBody,
        cancel: &CancellationToken,
    ) -> Result<bool> {
        let Some(kind) = body.kind.take() else {
            return Ok(false);
        };
        let store = self.files().ok();
        let form = tokio::select! {
            biased;
            () = cancel.cancelled() => return Err(cancelled()),
            form = body.reader.form(&kind, store) => form?,
        };
        let has_token = form
            .fields
            .iter()
            .any(|(name, value)| name == TOKEN_FIELD && visitor.is_form_token(value));
        body.form = Some(form);
        Ok(has_token)
    }

    /// Run a task of the application.
    pub(super) async fn run_task(
        self: &Arc<Self>,
        name: &str,
        payload: &str,
        scheduled: bool,
        cancel: CancellationToken,
    ) -> Result<()> {
        // The queue and retry records can outlive both the approval and the
        // task declaration. Check before creating any guest state.
        self.check_task(name, scheduled)?;
        self.check_required()?;
        // The job may be cancelled, but its record must not be.
        let call = Call::new(Some(Arc::clone(self)), None, cancel.child_token());
        let ended = self
            .dynamic()?
            .program
            .task(call, self.budget(), name, payload)
            .await;
        self.clean_up(ended.call).await;
        match ended.result {
            Ok(result) => result.map_err(|error| CallError::new(&error.code, error.message)),
            Err(failure) => Err(match failure {
                Failure::Cancelled => cancelled(),
                Failure::HandlerTime | Failure::TotalTime => {
                    CallError::new(code::TIMED_OUT, failure.to_string())
                }
                Failure::Memory => CallError::new(code::LIMIT_EXCEEDED, failure.to_string()),
                Failure::Trapped(reason) => {
                    self.log.write(&format!("Task {name} failed: {reason}"));
                    CallError::new(code::INTERNAL, "the task stopped unexpectedly")
                }
            }),
        }
    }

    /// Delete what the call did not keep. Not on a Tokio worker: it can be a
    /// lot.
    async fn clean_up(&self, call: Call) {
        if tokio::task::spawn_blocking(move || drop(call))
            .await
            .is_err()
        {
            log::error!("Cleaning up after a call of the application failed");
        }
    }

    /// Check what the handler returned and add what belongs to the session.
    async fn finish(
        &self,
        visitor: Option<&Visitor>,
        response: super::runtime::GuestResponse,
    ) -> std::result::Result<Answer, Refusal> {
        let wrong = |problem: &str| {
            self.report("answer", problem);
            Refusal::Failed
        };
        let status = StatusCode::from_u16(response.status)
            .ok()
            .filter(|status| (200..600).contains(&status.as_u16()))
            .ok_or_else(|| wrong("the status is not one from 200 to 599"))?;
        let mut headers = read_headers(&response.headers).map_err(|problem| wrong(&problem))?;
        let content = match response.content {
            super::runtime::Content::Empty => Content::Empty,
            super::runtime::Content::Bytes(bytes) if bytes.len() > MAX_RESPONSE_BYTES => {
                return Err(wrong("a response may have at most 16 MiB; use a file"));
            }
            super::runtime::Content::Bytes(bytes) => Content::Bytes(bytes.into()),
            super::runtime::Content::File(id) => {
                let (file, stored) = self.open_file(&id).await.map_err(|error| {
                    wrong(&format!("the file cannot be sent: {}", error.message))
                })?;
                Content::File(file, stored)
            }
        };
        if !matches!(content, Content::Empty) && !headers.contains_key(header::CONTENT_TYPE) {
            let media = match &content {
                Content::File(_, stored) if files::is_harmless(&stored.media) => {
                    stored.media.as_str()
                }
                _ => files::UNKNOWN_MEDIA,
            };
            let media = header::HeaderValue::from_str(media).map_err(|_error| Refusal::Failed)?;
            headers.insert(header::CONTENT_TYPE, media);
        }
        let cookie = visitor.and_then(Visitor::cookie);
        let is_private = matches!(content, Content::File(..))
            || visitor.is_some_and(|visitor| visitor.is_private);
        // A shared cache must never keep a cookie, whatever the handler says.
        if cookie.is_some() || (is_private && !headers.contains_key(header::CACHE_CONTROL)) {
            headers.insert(
                header::CACHE_CONTROL,
                header::HeaderValue::from_static("private, no-store"),
            );
        }
        if let Some(cookie) = cookie {
            let cookie =
                header::HeaderValue::from_str(&cookie).map_err(|_error| Refusal::Failed)?;
            headers.append(header::SET_COOKIE, cookie);
        }
        Ok(Answer {
            status,
            headers,
            content,
        })
    }

    async fn open_file(&self, id: &str) -> Result<(tokio::fs::File, Stored)> {
        let store = Arc::clone(self.files()?);
        let stored = store.stored(self.database()?, &self.stopping, id).await?;
        let wanted = id.to_owned();
        let file = tokio::task::spawn_blocking(move || {
            store.locate(&wanted).and_then(std::fs::File::open)
        })
        .await
        .map_err(failed("The file could not be opened"))?
        .map_err(failed("The file could not be opened"))?;
        Ok((tokio::fs::File::from_std(file), stored))
    }
}

fn field(name: impl Into<String>, value: impl Into<String>) -> super::runtime::Field {
    super::runtime::Field {
        name: name.into(),
        value: value.into(),
    }
}

/// What the handler learns about the request.
fn to_guest(
    request: Matched,
) -> impl FnOnce(wasmtime::component::Resource<RequestBody>) -> GuestRequest {
    let mut headers: Vec<_> = request
        .headers
        .iter()
        .filter(|(name, _)| {
            !HIDDEN_HEADERS.contains(&name.as_str()) && !name.as_str().starts_with("x-forwarded-")
        })
        .map(|(name, value)| field(name.as_str(), String::from_utf8_lossy(value.as_bytes())))
        .collect();
    headers.extend(own_cookies(&request.headers).map(|cookies| field("cookie", cookies)));
    move |body| GuestRequest {
        route: request.route.name,
        method: request.method.as_str().to_owned(),
        path: request.path,
        params: request
            .params
            .into_iter()
            .map(|(name, value)| field(name, value))
            .collect(),
        query: parse_query(request.query.as_bytes())
            .into_iter()
            .map(|(name, value)| field(name, value))
            .collect(),
        headers,
        https: request.is_https,
        body,
    }
}

fn read_headers(given: &[super::runtime::Field]) -> std::result::Result<HeaderMap, String> {
    let size = given.iter().fold(0_usize, |sum, header| {
        sum.saturating_add(header.name.len())
            .saturating_add(header.value.len())
    });
    if given.len() > MAX_RESPONSE_HEADERS || size > MAX_HEADER_BYTES {
        return Err("it has too many headers".to_owned());
    }
    let mut headers = HeaderMap::new();
    for given in given {
        let name = header::HeaderName::from_bytes(given.name.as_bytes())
            .map_err(|_error| "a header name is not valid".to_owned())?;
        let value = header::HeaderValue::from_str(&given.value)
            .map_err(|_error| format!("the header {name} has a value that is not valid"))?;
        if SERVER_HEADERS.contains(&name.as_str()) {
            return Err(format!("only RustHost sets the header {name}"));
        }
        if name == header::SET_COOKIE {
            let pair = given.value.split(';').next().unwrap_or_default();
            // Without a name, browsers send back the value alone, and that
            // could look like any cookie.
            let cookie = pair.split_once('=').map_or("", |(cookie, _)| cookie.trim());
            if cookie.is_empty() {
                return Err("a cookie needs a name".to_owned());
            }
            if is_reserved_cookie(cookie) {
                return Err("only RustHost sets its own cookies".to_owned());
            }
        }
        headers.append(name, value);
    }
    Ok(headers)
}
