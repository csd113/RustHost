//! Whole requests against real files, without a socket.

use std::{fs::File, io, path::Path, sync::Arc, time::Duration};

use http_body_util::{BodyExt as _, Empty};
use hyper::{Method, Request, Response, StatusCode, header};
use tokio::sync::watch;

use super::{
    FeatureFlags, HandlerConfig, ReadinessConfig,
    file_response::{BoxBody, FileRequest, failure_response, serve_favicon, serve_file},
    routes::{RouteConfig, route},
};
use crate::{
    app::{Mode, forms::Body},
    config::Config,
    runtime::{metrics::Metrics, status::RuntimeState},
    site::SiteSnapshot,
    test_support::TestSite,
};

type TestResult = Result<(), Box<dyn std::error::Error>>;

fn request(
    method: Method,
    path: &str,
    headers: &[(&str, &str)],
) -> hyper::http::Result<Request<()>> {
    let mut builder = Request::builder().method(method).uri(path);
    for (name, value) in headers {
        builder = builder.header(*name, *value);
    }
    builder.body(())
}

/// The body of a request that has none.
fn nothing() -> Body {
    Empty::new().map_err(|never| match never {}).boxed_unsync()
}

async fn body(response: Response<BoxBody>) -> io::Result<Vec<u8>> {
    Ok(response.into_body().collect().await?.to_bytes().to_vec())
}

pub fn handler(site: &TestSite, config: &Config) -> crate::Result<HandlerConfig> {
    let settings = site.data_dir().join("settings.toml");
    let snapshot = SiteSnapshot::prepare(config, site.data_dir(), Some(&settings))?;
    let (_sender, site_watch) = watch::channel(snapshot);
    Ok(HandlerConfig {
        site_watch,
        mode: watch::Sender::new(Mode::Static).subscribe(),
        visitor: "".into(),
        index_file: config.site.index_file.as_str().into(),
        flags: FeatureFlags {
            dir_listing: config.site.enable_directory_listing,
            expose_dotfiles: false,
            spa_routing: config.site.spa_routing,
            is_https: false,
        },
        state: RuntimeState::default(),
        readiness: ReadinessConfig {
            data_dir: Arc::from(site.data_dir()),
            log_dir: None,
        },
        csp: "".into(),
        redirects: Arc::default(),
        response_idle: Duration::from_secs(config.server.response_idle_secs),
    })
}

/// Detects a request that is counted twice or not at all, and a status that
/// lands in the wrong counter.
#[tokio::test]
async fn every_request_has_exactly_one_counted_outcome() -> TestResult {
    let site = TestSite::new()?;
    site.write("page.html", "hello")?;
    site.write("data.bin", "0123456789")?;
    let mut config = Config::default();
    config.site.enable_directory_listing = true;
    let handler = handler(&site, &config)?;
    let host = ("host", "localhost");
    let cases = [
        (request(Method::GET, "/page.html", &[host])?, 200, false),
        (request(Method::HEAD, "/page.html", &[host])?, 200, false),
        (
            request(
                Method::HEAD,
                "/page.html",
                &[host, ("accept-encoding", "*;q=0")],
            )?,
            406,
            true,
        ),
        (request(Method::GET, "/", &[host])?, 200, false),
        (request(Method::OPTIONS, "/", &[host])?, 200, false),
        (request(Method::GET, "/health", &[host])?, 200, false),
        (request(Method::GET, "/missing", &[host])?, 404, false),
        (request(Method::GET, "/favicon.ico", &[host])?, 404, false),
        (request(Method::GET, "/favicon.png", &[host])?, 404, false),
        (
            request(Method::GET, "/data.bin", &[host, ("range", "bytes=2-3")])?,
            206,
            false,
        ),
        (
            request(Method::GET, "/data.bin", &[host, ("range", "bytes=99-")])?,
            416,
            true,
        ),
        (request(Method::GET, "/.hidden", &[host])?, 403, true),
        (request(Method::POST, "/", &[host])?, 405, true),
        (request(Method::GET, "/ready", &[host])?, 503, true),
        (request(Method::GET, "/", &[])?, 400, true),
    ];
    for (request, status, is_error) in cases {
        let metrics = Arc::new(Metrics::new());
        let response = {
            let settings = RouteConfig::for_request(&handler, &Arc::default());
            route(&request, nothing(), &settings, &metrics).await
        };
        let counted = metrics.snapshot();
        let context = format!("{} {}", request.method(), request.uri());
        assert_eq!(response.status().as_u16(), status, "{context}");
        assert_eq!(
            (counted.requests, counted.errors),
            (u64::from(!is_error), u64::from(is_error)),
            "{context}"
        );
    }
    Ok(())
}

/// A drop is private even when an indirect route selects it. Direct URL
/// coverage does not exercise the separate SPA and error-page loaders.
#[tokio::test]
async fn a_dropped_package_is_never_a_fallback_page() -> TestResult {
    let site = TestSite::new()?;
    site.write("waiting.RHA", "private package")?;
    let mut config = Config::default();
    config.site.spa_routing = true;
    config.site.index_file = "waiting.RHA".to_owned();
    let app = handler(&site, &config)?;
    let request = request(Method::GET, "/missing", &[("host", "localhost")])?;
    let settings = RouteConfig::for_request(&app, &Arc::default());
    let response = route(&request, nothing(), &settings, &Arc::new(Metrics::new())).await;
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    config.site.error_404 = Some("waiting.RHA".to_owned());
    assert!(handler(&site, &config).is_err());
    site.write("fallback.html", "public fallback")?;
    config.site.error_404 = Some("fallback.html".to_owned());
    config.site.index_file = "fallback.html".to_owned();
    let app = handler(&site, &config)?;
    let settings = RouteConfig::for_request(&app, &Arc::default());
    let response = route(&request, nothing(), &settings, &Arc::new(Metrics::new())).await;
    assert_eq!(body(response).await?, b"public fallback");
    Ok(())
}

/// Detects a file that vanishes or becomes unreadable between lookup and open
/// ending the connection instead of producing the site's normal error response.
#[tokio::test]
async fn failures_before_the_body_share_one_policy() -> TestResult {
    let site = TestSite::new()?;
    site.write("sorry.html", "sorry")?;
    let request = request(Method::GET, "/favicon.ico", &[])?;
    let gone = site.path("gone.ico");
    let linked = site.path("linked.ico");
    std::fs::hard_link(site.path("sorry.html"), &linked)?;
    let file_request = FileRequest {
        req: &request,
        is_head: false,
        managed: true,
        canonical_root: site.data_dir(),
        csp: "",
    };
    // Opening a directory is refused as a permission error on every platform
    // and for every account, unlike a file with its permissions removed.
    for (path, kind) in [
        (gone.as_path(), io::ErrorKind::NotFound),
        (linked.as_path(), io::ErrorKind::PermissionDenied),
        (site.data_dir(), io::ErrorKind::PermissionDenied),
    ] {
        let favicon = serve_favicon(path, &file_request, "/favicon.ico").await;
        assert_eq!(favicon.err().map(|error| error.kind()), Some(kind));
        let file = serve_file(path, &file_request).await;
        assert_eq!(file.err().map(|error| error.kind()), Some(kind));
    }

    let mut config = Config::default();
    config.site.error_503 = Some("sorry.html".to_owned());
    assert!(SiteSnapshot::prepare(&config, site.data_dir(), None).is_err());
    std::fs::remove_file(linked)?;
    let page = SiteSnapshot::prepare(&config, site.data_dir(), None)?
        .error_503_page
        .clone();
    let status =
        |kind: io::ErrorKind, page| failure_response(&kind.into(), false, "", page).status();
    assert_eq!(status(io::ErrorKind::NotFound, None), StatusCode::NOT_FOUND);
    assert_eq!(
        status(io::ErrorKind::PermissionDenied, page.as_deref()),
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        status(io::ErrorKind::Other, None),
        StatusCode::INTERNAL_SERVER_ERROR
    );
    let custom = failure_response(&io::ErrorKind::Other.into(), false, "", page.as_deref());
    assert_eq!(custom.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(body(custom).await?, b"sorry");
    Ok(())
}

/// Detects a stale, foreign or unusable sidecar being served, or stopping the
/// source file from being served.
#[tokio::test]
async fn only_fresh_sidecars_inside_the_site_replace_the_source() -> TestResult {
    type Served = Result<(u16, String, Vec<u8>), Box<dyn std::error::Error>>;
    async fn served(source: &Path, root: &Path, headers: &[(&str, &str)]) -> Served {
        let request = request(Method::GET, "/app.css", headers)?;
        let response = serve_file(
            source,
            &FileRequest {
                req: &request,
                is_head: false,
                managed: true,
                canonical_root: root,
                csp: "",
            },
        )
        .await?;
        let status = response.status().as_u16();
        let etag = response
            .headers()
            .get(header::ETAG)
            .and_then(|etag| etag.to_str().ok())
            .unwrap_or_default()
            .to_owned();
        Ok((status, etag, body(response).await?))
    }

    let site = TestSite::new()?;
    let source = site.write("app.css", "source")?;
    let root = site.path("");
    let root = root.canonicalize()?;
    let modified = source.metadata()?.modified()?;
    let hour = Duration::from_secs(3600);
    for (suffix, encoding) in [("gz", "gzip"), ("br", "br")] {
        let accept = ("accept-encoding", encoding);
        let name = format!("app.css.{suffix}");
        assert_eq!(served(&source, &root, &[accept]).await?.2, b"source");
        let sidecar = site.write(&name, "sidecar")?;
        for (time, expected) in [
            (modified.checked_sub(hour), "source"),
            (Some(modified), "source"),
            (modified.checked_add(hour), "sidecar"),
        ] {
            File::options()
                .write(true)
                .open(&sidecar)?
                .set_modified(time.ok_or("time out of range")?)?;
            let (status, _, body) = served(&source, &root, &[accept]).await?;
            assert_eq!((status, body.as_slice()), (200, expected.as_bytes()));
        }
        // The fresh sidecar is never used without the matching encoding, and
        // revalidates with its own tag.
        assert_eq!(served(&source, &root, &[]).await?.2, b"source");
        let (_, etag, _) = served(&source, &root, &[accept]).await?;
        // HTTP permits each list to be split across multiple field lines.
        let headers = [
            ("accept-encoding", "identity;q=0"),
            accept,
            ("if-none-match", r#""other""#),
            ("if-none-match", &etag),
        ];
        let (status, _, _) = served(&source, &root, &headers).await?;
        assert_eq!(status, 304);
        std::fs::remove_file(&sidecar)?;

        std::fs::create_dir(&sidecar)?;
        assert_eq!(served(&source, &root, &[accept]).await?.2, b"source");
        std::fs::remove_dir(&sidecar)?;
        let outside = site.data_dir().join("outside");
        std::fs::write(&outside, "outside")?;
        File::options()
            .write(true)
            .open(&outside)?
            .set_modified(modified.checked_add(hour).ok_or("time out of range")?)?;
        std::fs::hard_link(&outside, &sidecar)?;
        assert_eq!(served(&source, &root, &[accept]).await?.2, b"source");
        std::fs::remove_file(&sidecar)?;
        #[cfg(unix)]
        {
            let drop = site.write("waiting.rha", "private")?;
            File::options()
                .write(true)
                .open(&drop)?
                .set_modified(modified.checked_add(hour).ok_or("time out of range")?)?;
            std::os::unix::fs::symlink(drop, &sidecar)?;
            assert_eq!(served(&source, &root, &[accept]).await?.2, b"source");
            std::fs::remove_file(&sidecar)?;
            std::os::unix::fs::symlink(&outside, &sidecar)?;
            assert_eq!(served(&source, &root, &[accept]).await?.2, b"source");
            std::fs::remove_file(&sidecar)?;
        }
    }
    Ok(())
}
