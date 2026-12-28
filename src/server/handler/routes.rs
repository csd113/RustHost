//! Request classification, filesystem dispatch, and access logging.

use std::time::{SystemTime, UNIX_EPOCH};

use hyper::{Method, Request, Response, StatusCode, header};
use std::{
    fs::OpenOptions,
    io::Write as _,
    path::Path,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
};

use super::super::fallback;
use super::file_response::{
    BoxBody, FileRequest, external_redirect_response, failure_response, html_response,
    inject_security_headers, method_not_allowed, method_not_allowed_with_allow,
    operational_text_response, options_response, redirect_response, sanitize_header_value,
    serve_favicon, serve_file, text_response,
};
use super::site_paths::{
    ResolveOptions, Resolved, build_directory_listing, percent_decode, resolve_path,
};
use super::{
    FeatureFlags, HandlerConfig, ReadinessConfig,
    application::{route_app, unavailable},
};
use crate::app::{Mode, forms::Body};
use crate::runtime::{metrics::SharedMetrics, status::RuntimeState};
use crate::site::{
    SiteSnapshot,
    favicon::{FaviconKind, FaviconResolution},
};

static READINESS_PROBE_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Immutable routing policy with one site snapshot selected for this request.
pub(super) struct RouteConfig {
    site: Arc<SiteSnapshot>,
    mode: Mode,
    index_file: Arc<str>,
    pub(super) csp: Arc<str>,
    pub(super) flags: FeatureFlags,
    state: RuntimeState,
    readiness: ReadinessConfig,
    /// Operator redirect or rewrite rules checked before filesystem resolution.
    redirects: Arc<Vec<crate::config::RedirectRule>>,
    pub(super) visitor: Arc<str>,
    /// What the idle timeout of the connection watches.
    progress: Arc<AtomicU64>,
}

impl RouteConfig {
    pub(super) fn for_request(config: &HandlerConfig, progress: &Arc<AtomicU64>) -> Self {
        let mode = config.mode.borrow().clone();
        let (site, index_file, flags) = match &mode {
            Mode::Static | Mode::Closed => (
                Arc::clone(&config.site_watch.borrow()),
                Arc::clone(&config.index_file),
                config.flags,
            ),
            // Settings for a site of plain files must not show more of an
            // application than its manifest does.
            Mode::Active(app) => (
                app.site(),
                Arc::from(app.manifest.public.index.as_str()),
                FeatureFlags {
                    dir_listing: false,
                    expose_dotfiles: false,
                    spa_routing: app.manifest.public.spa,
                    is_https: config.flags.is_https,
                },
            ),
        };
        Self {
            site,
            mode,
            index_file,
            csp: Arc::clone(&config.csp),
            flags,
            state: config.state.clone(),
            readiness: config.readiness.clone(),
            redirects: Arc::clone(&config.redirects),
            visitor: Arc::clone(&config.visitor),
            progress: Arc::clone(progress),
        }
    }

    /// Work goes on for this connection, although nothing is sent.
    pub(super) fn keep_connection(&self) {
        self.progress.fetch_add(1, Ordering::Relaxed);
    }
}

/// Answer one request. This is the only place that turns a failure into a
/// response, counts the outcome and writes the access record, so each request
/// gets exactly one of each.
pub(super) async fn route(
    req: &Request<()>,
    body: Body,
    cfg: &RouteConfig,
    metrics: &SharedMetrics,
) -> Response<BoxBody> {
    let response = route_request(req, body, cfg).await.unwrap_or_else(|error| {
        failure_response(
            &error,
            req.method() == Method::HEAD,
            &cfg.csp,
            cfg.site.error_503_page.as_deref(),
        )
    });
    let status = response.status();
    if is_error(status) {
        metrics.add_error();
    } else {
        metrics.add_request();
    }
    crate::logging::log_access(&crate::logging::AccessRecord {
        status: status.as_u16(),
        bytes_sent: response_size(&response),
    });
    inject_security_headers(response, cfg.flags.is_https, &cfg.csp)
}

/// A missing page is ordinary traffic. Every other 4xx or 5xx is an error.
fn is_error(status: StatusCode) -> bool {
    status != StatusCode::NOT_FOUND && (status.is_client_error() || status.is_server_error())
}

/// Errors returned here are answered by [`failure_response`].
async fn route_request(
    req: &Request<()>,
    body: Body,
    cfg: &RouteConfig,
) -> std::io::Result<Response<BoxBody>> {
    if !has_valid_host_header(req) {
        return Ok(text_response(
            StatusCode::BAD_REQUEST,
            "Bad Request",
            &cfg.csp,
            "",
        ));
    }
    if let Some(endpoint) = OperationalEndpoint::from_path(req.uri().path()) {
        return route_operational_endpoint(req, cfg, endpoint).await;
    }

    let decoded = percent_decode(req.uri().path());
    let is_read = matches!(*req.method(), Method::GET | Method::HEAD);
    let redirect = cfg.redirects.iter().find(|rule| decoded == rule.from);
    match &cfg.mode {
        Mode::Closed => return Ok(unavailable(cfg)),
        Mode::Active(app) if app.check_required().is_err() => return Ok(unavailable(cfg)),
        Mode::Active(app) if redirect.is_none() || !is_read => {
            if let Some(response) = route_app(app, req, body, cfg).await? {
                return Ok(response);
            }
        }
        Mode::Active(_) | Mode::Static => {}
    }
    if *req.method() == Method::OPTIONS {
        return Ok(options_response());
    }
    if !is_read {
        return Ok(method_not_allowed());
    }
    if let Some(rule) = redirect {
        let safe = sanitize_header_value(&rule.to);
        return external_redirect_response(&safe, rule.status, &cfg.csp);
    }
    if cfg.site.handler_only {
        return dispatch_resolved(Resolved::NotFound, req, cfg, &decoded).await;
    }
    if let Some(response) = route_favicon(req, cfg, &decoded).await? {
        return Ok(response);
    }
    route_static(req, cfg, decoded).await
}

fn file_request<'a>(req: &'a Request<()>, cfg: &'a RouteConfig) -> FileRequest<'a> {
    FileRequest {
        req,
        is_head: req.method() == Method::HEAD,
        managed: cfg.site.managed,
        canonical_root: &cfg.site.canonical_root,
        csp: &cfg.csp,
    }
}

async fn route_favicon(
    req: &Request<()>,
    cfg: &RouteConfig,
    decoded: &str,
) -> std::io::Result<Option<Response<BoxBody>>> {
    let Some(kind) = FaviconKind::from_route(decoded) else {
        return Ok(None);
    };
    // Filesystem resolution only needs the blocking pool for favicon requests.
    let favicon = Arc::clone(&cfg.site.favicon);
    let resolution = tokio::task::spawn_blocking(move || favicon.resolve(kind))
        .await
        .map_err(|error| {
            std::io::Error::other(format!("favicon resolution task failed: {error}"))
        })?;
    let response = match resolution {
        FaviconResolution::File(path) => {
            serve_favicon(&path, &file_request(req, cfg), decoded).await?
        }
        FaviconResolution::NotFound => {
            text_response(StatusCode::NOT_FOUND, "Not Found", &cfg.csp, decoded)
        }
        FaviconResolution::Forbidden => {
            text_response(StatusCode::FORBIDDEN, "Forbidden", &cfg.csp, decoded)
        }
    };
    Ok(Some(response))
}

async fn route_static(
    req: &Request<()>,
    cfg: &RouteConfig,
    decoded: String,
) -> std::io::Result<Response<BoxBody>> {
    let canonical_root = Arc::clone(&cfg.site.canonical_root);
    let index_file = Arc::clone(&cfg.index_file);
    let error_404_page = cfg.site.error_404_page.clone();
    let dir_listing = cfg.flags.dir_listing;
    let expose_dotfiles = cfg.flags.expose_dotfiles;
    let spa_routing = cfg.flags.spa_routing;

    let (resolved, decoded) = tokio::task::spawn_blocking(move || {
        let opts = ResolveOptions {
            canonical_root: canonical_root.as_ref(),
            url_path: &decoded,
            index_file: index_file.as_ref(),
            dir_listing,
            expose_dotfiles,
            spa_routing,
            error_404_page,
        };
        (resolve_path(&opts), decoded)
    })
    .await
    .map_err(|e| std::io::Error::other(format!("path resolution task failed: {e}")))?;

    dispatch_resolved(resolved, req, cfg, &decoded).await
}

#[derive(Clone, Copy)]
enum OperationalEndpoint {
    Health,
    Ready,
}

impl OperationalEndpoint {
    const fn from_path(path: &str) -> Option<Self> {
        match path.as_bytes() {
            b"/health" => Some(Self::Health),
            b"/ready" => Some(Self::Ready),
            _ => None,
        }
    }
}

async fn route_operational_endpoint(
    req: &Request<()>,
    cfg: &RouteConfig,
    endpoint: OperationalEndpoint,
) -> std::result::Result<Response<BoxBody>, std::io::Error> {
    if req.method() != Method::GET && req.method() != Method::HEAD {
        return Ok(method_not_allowed_with_allow("GET, HEAD"));
    }

    let is_head = req.method() == Method::HEAD;
    match endpoint {
        OperationalEndpoint::Health => Ok(operational_text_response(
            StatusCode::OK,
            "OK\n",
            is_head,
            &cfg.csp,
        )),
        OperationalEndpoint::Ready => {
            let readiness = cfg.readiness.clone();
            let site = Arc::clone(&cfg.site);
            let runtime_ready = cfg.state.read().ready;
            let status = tokio::task::spawn_blocking(move || {
                readiness_status(runtime_ready, site.readiness_root(), &readiness)
            })
            .await
            .map_err(|e| std::io::Error::other(format!("readiness check task failed: {e}")))?;

            match status {
                Ok(()) => Ok(operational_text_response(
                    StatusCode::OK,
                    "READY\n",
                    is_head,
                    &cfg.csp,
                )),
                Err(reason) => {
                    let body = format!("NOT READY: {}\n", reason.as_str());
                    Ok(operational_text_response(
                        StatusCode::SERVICE_UNAVAILABLE,
                        &body,
                        is_head,
                        &cfg.csp,
                    ))
                }
            }
        }
    }
}

#[derive(Clone, Copy)]
enum ReadinessFailure {
    StartupIncomplete,
    DataDirUnavailable,
    SiteRootUnavailable,
    LogDirUnavailable,
}

impl ReadinessFailure {
    const fn as_str(self) -> &'static str {
        match self {
            Self::StartupIncomplete => "startup incomplete",
            Self::DataDirUnavailable => "data directory unavailable",
            Self::SiteRootUnavailable => "site root unavailable",
            Self::LogDirUnavailable => "log directory unavailable",
        }
    }
}

fn readiness_status(
    runtime_ready: bool,
    canonical_root: &Path,
    readiness: &ReadinessConfig,
) -> std::result::Result<(), ReadinessFailure> {
    if !runtime_ready {
        return Err(ReadinessFailure::StartupIncomplete);
    }
    if !is_accessible_dir(readiness.data_dir.as_ref()) {
        return Err(ReadinessFailure::DataDirUnavailable);
    }
    if !is_accessible_dir(canonical_root) {
        return Err(ReadinessFailure::SiteRootUnavailable);
    }
    if let Some(log_dir) = &readiness.log_dir
        && !log_dir_is_writable(log_dir)
    {
        return Err(ReadinessFailure::LogDirUnavailable);
    }
    Ok(())
}

fn is_accessible_dir(path: &Path) -> bool {
    std::fs::metadata(path).is_ok_and(|metadata| metadata.is_dir())
        && std::fs::read_dir(path).is_ok()
}

fn log_dir_is_writable(path: &Path) -> bool {
    if !is_accessible_dir(path) {
        return false;
    }

    let suffix = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |duration| duration.as_nanos());
    let counter = READINESS_PROBE_COUNTER.fetch_add(1, Ordering::Relaxed);
    let probe = path.join(format!(
        ".rusthost-ready-check-{}-{suffix}-{counter}",
        std::process::id()
    ));
    write_readiness_probe(&probe)
}

fn write_readiness_probe(probe: &Path) -> bool {
    // Only clean up a file we created, including after a failed write.
    let Ok(mut file) = OpenOptions::new().write(true).create_new(true).open(probe) else {
        return false;
    };
    let result = file.write_all(b"ready\n");
    drop(file);
    let cleanup = std::fs::remove_file(probe);
    let cleanup_ok = cleanup.is_ok()
        || matches!(&cleanup, Err(error) if error.kind() == std::io::ErrorKind::NotFound);
    result.is_ok() && cleanup_ok
}

/// Map a [`Resolved`] value to an HTTP response.
///
/// Extracted from [`route`] to keep that function within the 100-line limit.
async fn dispatch_resolved(
    resolved: Resolved,
    req: &Request<()>,
    cfg: &RouteConfig,
    decoded: &str,
) -> std::io::Result<Response<BoxBody>> {
    let is_head = req.method() == Method::HEAD;
    Ok(match resolved {
        Resolved::File(abs_path) => serve_file(&abs_path, &file_request(req, cfg)).await?,
        Resolved::NotFound => text_response(StatusCode::NOT_FOUND, "Not Found", &cfg.csp, ""),
        Resolved::Redirect(mut location) => {
            if let Some(query) = req.uri().query() {
                location.push('?');
                location.push_str(query);
            }
            let safe = sanitize_header_value(&location);
            redirect_response(&safe, &cfg.csp)
        }
        Resolved::Fallback => cfg.site.error_503_page.as_deref().map_or_else(
            || {
                html_response(
                    StatusCode::SERVICE_UNAVAILABLE,
                    fallback::NO_SITE_HTML,
                    is_head,
                    &cfg.csp,
                    "",
                )
            },
            |page| page.response(is_head, &cfg.csp, ""),
        ),
        Resolved::Forbidden => text_response(StatusCode::FORBIDDEN, "Forbidden", &cfg.csp, ""),
        Resolved::DirectoryListing(dir_path) => {
            let decoded_owned = decoded.to_owned();
            let expose_dotfiles = cfg.flags.expose_dotfiles;
            let listing = tokio::task::spawn_blocking(move || {
                build_directory_listing(&dir_path, &decoded_owned, expose_dotfiles)
            })
            .await
            .map_err(|e| std::io::Error::other(format!("directory listing task failed: {e}")))??;
            html_response(StatusCode::OK, &listing, is_head, &cfg.csp, decoded)
        }
        Resolved::CustomError(page) => page.response(is_head, &cfg.csp, ""),
    })
}

fn has_valid_host_header<B>(req: &Request<B>) -> bool {
    let mut values = req.headers().get_all(header::HOST).iter();
    let Some(value) = values.next() else {
        return false;
    };
    if values.next().is_some() {
        return false;
    }
    value.to_str().is_ok_and(is_valid_host_value)
}

fn is_valid_host_value(host: &str) -> bool {
    let host = host.trim();
    if host.is_empty()
        || !host.is_ascii()
        || host.contains('/')
        || host.contains('\\')
        || host.contains('@')
        || host.contains("://")
    {
        return false;
    }

    if let Some(remainder) = host.strip_prefix('[') {
        let Some((addr, port)) = remainder.split_once(']') else {
            return false;
        };
        return !addr.is_empty()
            && addr.contains(':')
            && (port.is_empty() || port.strip_prefix(':').is_some_and(valid_host_port));
    }

    match host.rsplit_once(':') {
        Some((name, port)) => !name.is_empty() && !name.contains(':') && valid_host_port(port),
        None => !host.contains(':'),
    }
}

fn valid_host_port(raw: &str) -> bool {
    raw.parse::<u16>().is_ok_and(|port| port != 0)
}

fn response_size(resp: &Response<BoxBody>) -> Option<u64> {
    resp.headers()
        .get(header::CONTENT_LENGTH)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.parse::<u64>().ok())
}

#[cfg(test)]
#[path = "../../../tests/unit/server/handler/routes.rs"]
mod tests;
