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
    access::{SIGNED_OUT, SignedIn, TOO_MANY_ATTEMPTS, WRONG_LOGIN},
    actions::{Action, hide_folders},
    policy::Entrance,
    status,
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

// The names start with what visitors' cookies of an application may not use, as
// cookies do not belong to one port.
const COOKIE: &str = "rusthost_admin";
const HTTPS_COOKIE: &str = "__Host-rusthost_admin";

const PAGE: &str = include_str!("web/index.html");
const STYLE: &str = include_str!("web/style.css");
const SCRIPTS: [(&str, &str); 7] = [
    ("/js/main.js", include_str!("web/js/main.js")),
    ("/js/core.js", include_str!("web/js/core.js")),
    ("/js/overview.js", include_str!("web/js/overview.js")),
    ("/js/application.js", include_str!("web/js/application.js")),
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

/// Answer one request.
pub async fn answer(
    admin: &Arc<Admin>,
    entrance: &Entrance,
    peer: IpAddr,
    request: Request<Incoming>,
) -> Response<Body> {
    let mut response = if is_ours(entrance, &request) {
        route(admin, entrance, peer, request)
            .await
            .unwrap_or_else(|error| failure(admin, &error))
    } else {
        text(
            StatusCode::MISDIRECTED_REQUEST,
            "text/plain; charset=utf-8",
            "This address is not part of the administration page. Open it with the address that \
             RustHost shows, or add the name to [admin] hosts in settings.toml.\n",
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

/// Requests for a proxy name their target twice; this is none.
fn is_ours(entrance: &Entrance, request: &Request<Incoming>) -> bool {
    request.uri().authority().is_none() && entrance.accepts_host(request.headers())
}

async fn route(
    admin: &Arc<Admin>,
    entrance: &Entrance,
    peer: IpAddr,
    request: Request<Incoming>,
) -> Result<Response<Body>> {
    let path = request.uri().path().to_owned();
    if matches!(*request.method(), Method::GET | Method::HEAD) {
        return match path.as_str() {
            path if path.starts_with("/api/") => {
                session(admin, entrance, request.headers())?;
                read(admin, path).map(|value| json_response(admin, value))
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
        return Err(refuse(FOREIGN, "this request did not come from this page"));
    }
    if path == "/api/sign-in" {
        let SignIn { username, password } = read_json(request).await?;
        let signed_in = admin.access.sign_in(peer, &username, password).await?;
        admin.watch.refresh();
        return with_cookie(admin, entrance, &signed_in);
    }
    let headers = request.headers().clone();
    let cookie = session(admin, entrance, &headers)?;
    // The session may have ended while a body arrived.
    let is_signed_in = || session(admin, entrance, &headers).map(drop);
    match path.as_str() {
        "/api/sign-out" => {
            admin.access.sign_out(&cookie);
            let mut response = json_response(admin, Value::Null);
            set_cookie(&mut response, entrance, "", "; Max-Age=0")?;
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
            with_cookie(admin, entrance, &signed_in)
        }
        "/api/actions" => {
            let action: Action = read_json(request).await?;
            is_signed_in()?;
            let operation = admin.start(action)?;
            operation.settle().await;
            Ok(json_response(admin, to_value(operation.state(true))?))
        }
        "/api/uploads" => {
            let id = admin.uploads.receive(request.into_body()).await?;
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

fn read(admin: &Admin, path: &str) -> Result<Value> {
    match path {
        "/api/status" => Ok(status::status(admin)),
        "/api/settings" => Ok(status::settings(&admin.config, &admin.origins)),
        path => {
            let id = path
                .strip_prefix("/api/operations/")
                .ok_or_else(not_found)?;
            to_value(admin.operations.find(number(id)?)?.state(true))
        }
    }
}

fn to_value(value: impl serde::Serialize) -> Result<Value> {
    serde_json::to_value(value).map_err(failed("The answer cannot be shown"))
}

fn number(text: &str) -> Result<u64> {
    text.parse().map_err(|_not_a_number| not_found())
}

fn not_found() -> CallError {
    refuse(NOT_FOUND, "there is nothing at this address")
}

/// The cookie of a request that belongs to a session. A request that changes
/// something needs the session's token as well.
fn session(admin: &Admin, entrance: &Entrance, headers: &HeaderMap) -> Result<String> {
    let (cookie, token) = cookies(entrance, headers)
        .find_map(|cookie| Some((cookie, admin.access.session(cookie)?)))
        .ok_or_else(|| refuse(SIGNED_OUT, "sign in first"))?;
    // Browsers send the cookie to every port of this host, so other servers may
    // see it. The token stays in the storage of this page, and other sites cannot
    // send this header without permission, which is never given.
    let sent = headers.get(TOKEN).and_then(|value| value.to_str().ok());
    if sent.is_some_and(|sent| super::access::is_same(sent, &token)) {
        Ok(cookie.to_owned())
    } else {
        Err(refuse(FOREIGN, "this request has no valid token"))
    }
}

/// A page on another port of this host can add cookies of the same name, so
/// there may be several. Only one of them is a session.
fn cookies<'a>(
    entrance: &Entrance,
    headers: &'a HeaderMap,
) -> impl Iterator<Item = &'a str> + use<'a> {
    let wanted = cookie_name(entrance);
    headers
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|value| value.split(';'))
        .filter_map(|pair| pair.trim().split_once('='))
        .filter(move |(name, _)| *name == wanted)
        .map(|(_, value)| value)
}

/// A plain HTTP page exists on loopback only.
const fn cookie_name(entrance: &Entrance) -> &'static str {
    if entrance.is_remote {
        HTTPS_COOKIE
    } else {
        COOKIE
    }
}

fn with_cookie(
    admin: &Arc<Admin>,
    entrance: &Entrance,
    signed_in: &SignedIn,
) -> Result<Response<Body>> {
    let mut response = json_response(admin, json!({ "token": signed_in.form_token }));
    set_cookie(&mut response, entrance, &signed_in.cookie, "")?;
    Ok(response)
}

/// It ends with the browser.
fn set_cookie(
    response: &mut Response<Body>,
    entrance: &Entrance,
    value: &str,
    extra: &str,
) -> Result<()> {
    let name = cookie_name(entrance);
    let secure = if entrance.is_remote { "; Secure" } else { "" };
    let cookie = format!("{name}={value}; Path=/; HttpOnly; SameSite=Strict{secure}{extra}");
    let cookie = cookie
        .parse()
        .map_err(failed("The session could not be sent"))?;
    response.headers_mut().insert(header::SET_COOKIE, cookie);
    Ok(())
}

async fn read_json<T: DeserializeOwned>(request: Request<Incoming>) -> Result<T> {
    let invalid = || refuse(code::INVALID_ARGUMENTS, "the request cannot be understood");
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
        .map_err(|_elapsed| refuse(code::INVALID_ARGUMENTS, "the request took too long"))?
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
    hide_folders(&mut value, &admin.folders);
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
