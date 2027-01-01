use hyper::{HeaderMap, header, http::HeaderValue};

use super::Entrance;
use crate::host::config::{Config, ManualCertConfig};

type TestResult = Result<(), Box<dyn std::error::Error>>;

fn entrance(bind: &str, has_certificate: bool) -> Result<Entrance, String> {
    let mut config = Config::default();
    config.admin.bind = bind
        .parse()
        .map_err(|_invalid| "not an address".to_owned())?;
    config.admin.hosts = vec!["server.home".to_owned()];
    if has_certificate {
        config.tls.enabled = true;
        config.tls.manual_cert = Some(ManualCertConfig {
            cert_path: "cert.pem".to_owned(),
            key_path: "key.pem".to_owned(),
        });
    }
    Entrance::new(&config)
}

fn headers(name: header::HeaderName, value: &str) -> Result<HeaderMap, Box<dyn std::error::Error>> {
    let mut headers = HeaderMap::new();
    headers.insert(name, value.parse()?);
    Ok(headers)
}

/// Detects a page that listens on the internet, or in a network without HTTPS.
#[test]
fn it_listens_here_or_encrypted_in_a_private_network() {
    for bind in ["127.0.0.1", "::1"] {
        assert!(entrance(bind, false).is_ok_and(|entrance| !entrance.is_remote));
    }
    for bind in ["192.168.1.5", "10.0.0.2", "100.100.0.1", "fd00::2"] {
        assert!(entrance(bind, true).is_ok_and(|entrance| entrance.is_remote));
        assert!(
            entrance(bind, false).is_err(),
            "{bind} without a certificate"
        );
    }
    for bind in [
        "0.0.0.0",
        "::",
        "::ffff:0.0.0.0",
        "203.0.113.4",
        "100.128.0.1",
        "2001:db8::1",
    ] {
        assert!(entrance(bind, true).is_err(), "{bind}");
    }
}

/// Detects DNS rebinding and requests that pages of other sites or of other
/// ports of this computer make.
#[test]
fn only_its_own_names_and_port_count() -> TestResult {
    let local = entrance("127.0.0.1", false)?;
    for host in [
        "localhost:9080",
        "127.0.0.1:9080",
        "[::1]:9080",
        "LocalHost:9080",
        "server.home:9080",
        "server.home.:9080",
    ] {
        assert!(
            local.accepted_port(&headers(header::HOST, host)?).is_some(),
            "{host}"
        );
    }
    for host in [
        "localhost",
        "localhost:8080",
        "evil.example:9080",
        "localhost:9080.evil.example",
        "me@localhost:9080",
        "localhost..:9080",
        "localhost:9080/path",
        "localhost:",
        "localhost:99999",
        ".:9080",
        "",
    ] {
        assert!(
            local.accepted_port(&headers(header::HOST, host)?).is_none(),
            "{host}"
        );
    }
    let mut forwarded = headers(header::HOST, "evil.example:9080")?;
    forwarded.insert(
        "x-forwarded-host",
        HeaderValue::from_static("localhost:9080"),
    );
    assert!(local.accepted_port(&forwarded).is_none());

    // A browser keeps the dot at the end of a name in both headers.
    for origin in ["http://localhost:9080", "http://server.home.:9080"] {
        assert!(
            local.accepts_origin(&headers(header::ORIGIN, origin)?),
            "{origin}"
        );
    }
    for origin in [
        "http://me@localhost:9080",
        "http://localhost:9080/",
        "http://localhost:9080/path",
        "http://localhost:9080, http://evil.example",
        "http://localhost.evil.example:9080",
        "http:localhost:9080",
        "http://localhost:8080",
        "http://localhost",
        "https://localhost:9080",
        "http://evil.example:9080",
        "null",
    ] {
        assert!(
            !local.accepts_origin(&headers(header::ORIGIN, origin)?),
            "{origin}"
        );
    }
    assert!(!local.accepts_origin(&HeaderMap::new()));

    let remote = entrance("192.168.1.5", true)?;
    assert!(remote.accepts_origin(&headers(header::ORIGIN, "https://192.168.1.5:9080")?));
    assert!(!remote.accepts_origin(&headers(header::ORIGIN, "http://192.168.1.5:9080")?));
    assert!(
        remote
            .accepted_port(&headers(header::HOST, "localhost:9080")?)
            .is_none()
    );
    Ok(())
}
