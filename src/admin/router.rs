//! Requests to the administration page.
//!
//! Every request has to name this page as its host. A request that changes
//! something also has to come from this page, and, except for the sign-in, to
//! carry the token of its session next to the cookie.

use std::{net::IpAddr, sync::Arc, time::Duration};

use bytes::Bytes;
use http_body_util::{BodyExt as _, Full, Limited};
use hyper::{
    HeaderMap, Method, Request, Response, StatusCode,
    body::Incoming,
    header::{self, HeaderName, HeaderValue},
};
use serde::{Deserialize, de::DeserializeOwned};
use serde_json::{Value, json};

use super::{
    Admin,
    access::{Check, Protected, SIGNED_OUT, SignedIn, TOO_MANY_ATTEMPTS, WRONG_LOGIN},
    actions::Action,
    operations::Operation,
    policy::Entrance,
    status,
    uploads::Limit,
};
use crate::{
    management::finish,
    plugins::failure::{CallError, NOT_FOUND, Result, code, failed, refuse},
};

const MAX_JSON_BYTES: usize = 256 * 1024;
/// For all of it. Otherwise a few slow requests could keep everybody out.
const JSON_TIMEOUT: Duration = Duration::from_secs(10);
const TOKEN: HeaderName = HeaderName::from_static("x-rusthost-token");
const FOREIGN: &str = "foreign-request";

const PAGE: &str = include_str!("web/index.html");
const STYLE: &str = include_str!("web/style.css");
const SCRIPTS: [(&str, &str); 9] = [
    ("/js/main.js", include_str!("web/js/main.js")),
    ("/js/core.js", include_str!("web/js/core.js")),
    ("/js/operations.js", include_str!("web/js/operations.js")),
    ("/js/overview.js", include_str!("web/js/overview.js")),
    ("/js/application.js", include_str!("web/js/application.js")),
    ("/js/packages.js", include_str!("web/js/packages.js")),
    ("/js/settings.js", include_str!("web/js/settings.js")),
    ("/js/plugins.js", include_str!("web/js/plugins.js")),
    ("/js/install.js", include_str!("web/js/install.js")),
];
/// It applies the chosen theme before the first paint.
const THEME: &str = include_str!("web/js/theme.js");
const ICON: &str = include_str!("web/icon.svg");

const CSP: &str = "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; \
                   connect-src 'self'; form-action 'none'; base-uri 'none'; \
                   frame-ancestors 'none'";

pub type Body = Full<Bytes>;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SignIn {
    username: String,
    password: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct NewLogin {
    current: String,
    username: String,
    /// Keeps the current one if absent.
    password: Option<String>,
}

/// The password again, for one action.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Confirmation {
    password: String,
    action: Protected,
}

/// The name of the session cookie, and whether it needs HTTPS.
struct Cookie {
    name: String,
    is_secure: bool,
}

impl Cookie {
    /// Browsers send a cookie to every port of its host. The port in the name
    /// keeps two instances from replacing each other's session. It does not
    /// keep the cookie from other servers: the token of the session does that.
    ///
    /// The name starts with what visitors' cookies of an application may not
    /// use. A plain HTTP page exists on loopback only.
    fn new(entrance: &Entrance, port: u16) -> Self {
        let prefix = if entrance.is_remote { "__Host-" } else { "" };
        Self {
            name: format!("{prefix}rusthost_admin_{port}"),
            is_secure: entrance.is_remote,
        }
    }

    /// Another server on this host can add cookies of the same name, so there
    /// may be several. Only one of them is a session.
    fn values<'a>(&self, headers: &'a HeaderMap) -> impl Iterator<Item = &'a str> {
        headers
            .get_all(header::COOKIE)
            .iter()
            .filter_map(|value| value.to_str().ok())
            .flat_map(|value| value.split(';'))
            .filter_map(|pair| pair.trim().split_once('='))
            .filter(|(name, _)| *name == self.name)
            .map(|(_, value)| value)
    }

    /// It ends with the browser.
    fn set(&self, response: &mut Response<Body>, value: &str, extra: &str) -> Result<()> {
        let Self { name, is_secure } = self;
        let secure = if *is_secure { "; Secure" } else { "" };
        let cookie = format!("{name}={value}; Path=/; HttpOnly; SameSite=Strict{secure}{extra}");
        let cookie = cookie
            .parse()
            .map_err(failed("The session could not be sent"))?;
        response.headers_mut().insert(header::SET_COOKIE, cookie);
        Ok(())
    }
}

/// Answer one request.
pub async fn answer(
    admin: &Arc<Admin>,
    entrance: &Entrance,
    peer: IpAddr,
    request: Request<Incoming>,
) -> Response<Body> {
    let mut response = if let Some(port) = own_port(entrance, &request) {
        route(admin, entrance, &Cookie::new(entrance, port), peer, request)
            .await
            .unwrap_or_else(|error| failure(admin, &error))
    } else {
        text(
            StatusCode::MISDIRECTED_REQUEST,
            "text/plain; charset=utf-8",
            "Unknown administration address. Use the address RustHost displays or add the host \
             name to hosts under [admin] in settings.toml and restart RustHost.\n",
        )
    };
    let headers = response.headers_mut();
    for (name, value) in [
        (header::CONTENT_SECURITY_POLICY, CSP),
        (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
        (header::X_FRAME_OPTIONS, "DENY"),
        (header::REFERRER_POLICY, "same-origin"),
        (header::CACHE_CONTROL, "no-store"),
        (
            HeaderName::from_static("cross-origin-resource-policy"),
            "same-origin",
        ),
        (
            HeaderName::from_static("cross-origin-opener-policy"),
            "same-origin",
        ),
    ] {
        headers.insert(name, HeaderValue::from_static(value));
    }
    response
}

/// The port the browser uses, if the request is for this page. Requests for a
/// proxy name their target twice; this is none.
fn own_port(entrance: &Entrance, request: &Request<Incoming>) -> Option<u16> {
    if request.uri().authority().is_some() {
        return None;
    }
    entrance.accepted_port(request.headers())
}

async fn route(
    admin: &Arc<Admin>,
    entrance: &Entrance,
    cookie: &Cookie,
    peer: IpAddr,
    request: Request<Incoming>,
) -> Result<Response<Body>> {
    let path = request.uri().path().to_owned();
    if matches!(*request.method(), Method::GET | Method::HEAD) {
        return match path.as_str() {
            path if path.starts_with("/api/") => {
                session(admin, cookie, request.headers())?;
                if let Some(part) = path.strip_prefix("/api/downloads/") {
                    return download(admin, part).await;
                }
                read(admin, request.uri())
            }
            path => file(path).ok_or_else(not_found),
        };
    }
    if *request.method() != Method::POST {
        return Ok(text(
            StatusCode::METHOD_NOT_ALLOWED,
            "text/plain; charset=utf-8",
            "Method Not Allowed\n",
        ));
    }
    if !entrance.accepts_origin(request.headers()) {
        return Err(refuse(FOREIGN, "requests must come from this page"));
    }
    if path == "/api/sign-in" {
        let SignIn { username, password } = read_json(request).await?;
        let signed_in = admin.access.sign_in(peer, &username, password).await?;
        admin.watch.wake();
        return with_cookie(admin, cookie, &signed_in);
    }
    let headers = request.headers().clone();
    let own = session(admin, cookie, &headers)?;
    // The session may have ended while a body arrived.
    let is_signed_in = || session(admin, cookie, &headers).map(drop);
    match path.as_str() {
        "/api/sign-out" => {
            admin.access.sign_out(&own);
            let mut response = json_response(admin, Value::Null);
            cookie.set(&mut response, "", "; Max-Age=0")?;
            Ok(response)
        }
        "/api/account" => {
            let NewLogin {
                current,
                username,
                password,
            } = read_json(request).await?;
            is_signed_in()?;
            let access = Arc::clone(&admin.access);
            let change = async move { access.change(peer, current, username, password).await };
            let signed_in = finish(change).await?;
            with_cookie(admin, cookie, &signed_in)
        }
        "/api/actions" => {
            let action: Action = read_json(request).await?;
            is_signed_in()?;
            // It was given to one session, which the service cannot tell.
            if let Some(approval) = action.approval()
                && !admin.access.is_approved_for(&own, approval)
            {
                return Err(refuse(
                    code::NOT_APPROVED,
                    "enter the administrator password again to confirm this action",
                ));
            }
            let operation = admin.start(action).await?;
            show(admin, &operation)
        }
        "/api/authorize" => {
            let Confirmation { password, action } = read_json(request).await?;
            is_signed_in()?;
            let session = Some((peer, own.as_str()));
            let approval = admin.access.authorize(session, password, action).await?;
            Ok(json_response(admin, json!({ "approval": approval })))
        }
        "/api/uploads" | "/api/uploads/app" => {
            let packages = &admin.config.packages;
            let limit = if path == "/api/uploads" {
                Limit {
                    max_bytes: packages.plugin_size,
                    setting: "max_plugin_size",
                }
            } else {
                Limit {
                    max_bytes: packages.app_size,
                    setting: "max_app_size",
                }
            };
            let id = admin.uploads.receive(request.into_body(), limit).await?;
            Ok(json_response(admin, json!({ "upload": id })))
        }
        path => {
            let id = path
                .strip_prefix("/api/operations/")
                .and_then(|rest| rest.strip_suffix("/cancel"))
                .ok_or_else(not_found)?;
            admin.operations.find(number(id)?)?.cancel.cancel();
            Ok(json_response(admin, Value::Null))
        }
    }
}

/// One part of a package that was built here: `<name>/<number>`.
async fn download(admin: &Admin, part: &str) -> Result<Response<Body>> {
    let (id, part) = part.split_once('/').ok_or_else(not_found)?;
    let bytes = admin.uploads.part(id, number(part)?).await?;
    Ok(text(StatusCode::OK, "application/octet-stream", bytes))
}

fn read(admin: &Admin, uri: &hyper::Uri) -> Result<Response<Body>> {
    match uri.path() {
        "/api/status" => Ok(json_response(admin, status::status(admin))),
        "/api/settings" => {
            if uri.query() == Some("resume") {
                admin.watch.wake();
            }
            let settings = status::settings(&admin.config, &admin.origins);
            Ok(json_response(admin, settings))
        }
        path => {
            let id = path
                .strip_prefix("/api/operations/")
                .ok_or_else(not_found)?;
            show(admin, admin.operations.find(number(id)?)?.as_ref())
        }
    }
}

/// How an operation is doing, with its result.
fn show(admin: &Admin, operation: &Operation) -> Result<Response<Body>> {
    let mut state =
        serde_json::to_value(operation.state()).map_err(failed("The answer cannot be shown"))?;
    admin.folders.hide(&mut state);
    // The result had its folders hidden when it was finished, except in the
    // settings, which have to arrive as they are.
    if let (Some(state), Some(result)) = (state.as_object_mut(), operation.result()) {
        state.insert("result".to_owned(), result);
    }
    Ok(json(&state))
}

fn number(text: &str) -> Result<u64> {
    text.parse().map_err(|_not_a_number| not_found())
}

fn not_found() -> CallError {
    refuse(NOT_FOUND, "page not found")
}

/// The cookie of a request that belongs to a session and has its token.
///
/// Browsers send the cookie to every port of this host, so other servers may
/// see it. The token stays in the storage of this page, and other sites cannot
/// send this header without permission, which is never given.
fn session(admin: &Admin, cookie: &Cookie, headers: &HeaderMap) -> Result<String> {
    let token = headers.get(TOKEN).and_then(|value| value.to_str().ok());
    let mut refused = refuse(SIGNED_OUT, "sign in first");
    for value in cookie.values(headers) {
        match admin.access.check(value, token) {
            Check::Valid => return Ok(value.to_owned()),
            Check::WrongToken => refused = refuse(FOREIGN, "this request has no valid token"),
            Check::SignedOut => {}
        }
    }
    Err(refused)
}

fn with_cookie(admin: &Admin, cookie: &Cookie, signed_in: &SignedIn) -> Result<Response<Body>> {
    let mut response = json_response(admin, json!({ "token": signed_in.form_token }));
    cookie.set(&mut response, &signed_in.cookie, "")?;
    Ok(response)
}

async fn read_json<T: DeserializeOwned>(request: Request<Incoming>) -> Result<T> {
    let invalid = || refuse(code::INVALID_ARGUMENTS, "invalid request");
    let is_json = request
        .headers()
        .get(header::CONTENT_TYPE)
        .is_some_and(|kind| kind == "application/json");
    if !is_json {
        return Err(invalid());
    }
    let body = Limited::new(request.into_body(), MAX_JSON_BYTES).collect();
    let body = tokio::time::timeout(JSON_TIMEOUT, body)
        .await
        .map_err(|_elapsed| refuse(code::INVALID_ARGUMENTS, "the request timed out"))?
        .map_err(|_incomplete| invalid())?;
    // The reason could quote a password.
    serde_json::from_slice(&body.to_bytes()).map_err(|_invalid| invalid())
}

fn failure(admin: &Admin, error: &CallError) -> Response<Body> {
    let status = match error.code.as_str() {
        SIGNED_OUT => StatusCode::UNAUTHORIZED,
        FOREIGN | WRONG_LOGIN => StatusCode::FORBIDDEN,
        TOO_MANY_ATTEMPTS => StatusCode::TOO_MANY_REQUESTS,
        NOT_FOUND => StatusCode::NOT_FOUND,
        code::INTERNAL => StatusCode::INTERNAL_SERVER_ERROR,
        _ => StatusCode::BAD_REQUEST,
    };
    let mut response = json_response(admin, json!({ "error": error }));
    *response.status_mut() = status;
    response
}

fn json_response(admin: &Admin, mut value: Value) -> Response<Body> {
    admin.folders.hide(&mut value);
    json(&value)
}

fn json(value: &Value) -> Response<Body> {
    text(StatusCode::OK, "application/json", value.to_string())
}

fn text(status: StatusCode, kind: &'static str, body: impl Into<Bytes>) -> Response<Body> {
    let mut response = Response::new(Full::new(body.into()));
    *response.status_mut() = status;
    response
        .headers_mut()
        .insert(header::CONTENT_TYPE, HeaderValue::from_static(kind));
    response
}

/// The files of the page. They hold no data of this instance.
fn file(path: &str) -> Option<Response<Body>> {
    let script = "text/javascript; charset=utf-8";
    let (kind, content) = match path {
        "/" => ("text/html; charset=utf-8", PAGE),
        "/style.css" => ("text/css; charset=utf-8", STYLE),
        "/theme.js" => (script, THEME),
        "/icon.svg" => ("image/svg+xml", ICON),
        path => {
            let (_, content) = SCRIPTS.iter().find(|(name, _)| *name == path)?;
            (script, *content)
        }
    };
    Some(text(StatusCode::OK, kind, content))
}
