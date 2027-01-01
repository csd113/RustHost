//! Downloads over HTTPS, only when the operator asks for something.
//!
//! Requests carry nothing that identifies this installation.

use std::{io, sync::Arc, time::Duration};

use bytes::Bytes;
use http_body_util::{BodyExt as _, Empty};
use hyper::{
    Request, StatusCode, Uri,
    header::{HOST, LOCATION},
};
use hyper_util::rt::TokioIo;
use tokio::{net::TcpStream, time::timeout};
use tokio_rustls::{
    TlsConnector,
    rustls::{ClientConfig, RootCertStore, crypto::aws_lc_rs, pki_types::ServerName},
};

use crate::plugins::failure::{Result, SOURCE_FAILED, failed, refuse};

const CONNECT_TIMEOUT: Duration = Duration::from_secs(15);
/// Longest silence during a transfer.
const IDLE_TIMEOUT: Duration = Duration::from_secs(30);
const MAX_REDIRECTS: usize = 5;

pub struct Fetcher {
    tls: TlsConnector,
}

impl Fetcher {
    /// Trust the certificate authorities of the operating system.
    ///
    /// # Errors
    /// Fails if the system has no usable certificate authorities or the
    /// provider cannot support the default TLS protocol versions.
    pub fn new() -> Result<Self> {
        let mut roots = RootCertStore::empty();
        let (added, _ignored) =
            roots.add_parsable_certificates(rustls_native_certs::load_native_certs().certs);
        if added == 0 {
            return Err(refuse(
                SOURCE_FAILED,
                "this system has no certificate authorities, so downloads cannot be checked",
            ));
        }
        let provider = Arc::new(aws_lc_rs::default_provider());
        let config = ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(failed("Unsupported TLS setup for downloads"))?
            .with_root_certificates(roots)
            .with_no_client_auth();
        Ok(Self {
            tls: TlsConnector::from(Arc::new(config)),
        })
    }

    /// GitHub metadata authenticates the digest. Never follow a redirect
    /// from this API, even to another HTTPS server.
    pub(super) async fn github_api(&self, url: &str, max: u64) -> Result<Vec<u8>> {
        let url = url
            .parse::<Uri>()
            .map_err(|_invalid| refuse(SOURCE_FAILED, "invalid GitHub URL"))?;
        let mut bytes = Vec::new();
        if url.authority().map(hyper::http::uri::Authority::as_str) != Some("api.github.com")
            || self
                .request(&url, max, &mut bytes, &mut |_| {})
                .await?
                .is_some()
        {
            return Err(refuse(
                SOURCE_FAILED,
                "unexpected GitHub API redirect or host",
            ));
        }
        Ok(bytes)
    }

    /// Download into memory.
    ///
    /// # Errors
    /// Fails for anything but a complete answer of at most `max` bytes.
    pub async fn read(&self, url: &str, max: u64) -> Result<Vec<u8>> {
        let mut content = Vec::new();
        self.download(url, max, &mut content, |_| {}).await?;
        Ok(content)
    }

    /// Download into `output` and report the bytes received so far.
    ///
    /// # Errors
    /// Fails for anything but a complete answer of at most `max` bytes.
    pub async fn download(
        &self,
        url: &str,
        max: u64,
        output: &mut (dyn io::Write + Send),
        mut progress: impl FnMut(u64) + Send,
    ) -> Result<()> {
        self.transfer(url, max, output, &mut progress, false).await
    }

    /// Package authors cannot redirect operator checks to another origin.
    /// GitHub release downloads use a separate, fixed asset host.
    pub(crate) async fn app_file(
        &self,
        url: &str,
        max: u64,
        output: &mut (dyn io::Write + Send),
        mut progress: impl FnMut(u64) + Send,
    ) -> Result<()> {
        self.transfer(url, max, output, &mut progress, true).await
    }

    async fn transfer(
        &self,
        url: &str,
        max: u64,
        output: &mut (dyn io::Write + Send),
        progress: &mut (impl FnMut(u64) + Send),
        app: bool,
    ) -> Result<()> {
        let mut url: Uri = url
            .parse()
            .map_err(|_invalid| refuse(SOURCE_FAILED, "the address is not valid"))?;
        let origin = url.authority().cloned();
        let release = url.host() == Some("github.com")
            && url
                .path()
                .starts_with("/csd113/RustHost-Plugins/releases/download/");
        for _ in 0..=MAX_REDIRECTS {
            if app
                && url.authority() != origin.as_ref()
                && !(origin.as_ref().is_some_and(|a| a.as_str() == "github.com")
                    && url
                        .authority()
                        .is_some_and(|a| a.as_str() == "release-assets.githubusercontent.com"))
            {
                return Err(refuse(
                    SOURCE_FAILED,
                    "the application source redirected to an unapproved host",
                ));
            }
            if release
                && !matches!(
                    url.authority().map(hyper::http::uri::Authority::as_str),
                    Some("github.com" | "release-assets.githubusercontent.com")
                )
            {
                return Err(refuse(SOURCE_FAILED, "unexpected GitHub release redirect"));
            }
            match self.request(&url, max, output, progress).await? {
                Some(location) => url = follow(&url, &location)?,
                None => return Ok(()),
            }
        }
        Err(refuse(SOURCE_FAILED, "the server redirects too often"))
    }

    /// One request. Returns the new address if the server redirects.
    async fn request(
        &self,
        url: &Uri,
        max: u64,
        output: &mut (dyn io::Write + Send),
        progress: &mut (impl FnMut(u64) + Send),
    ) -> Result<Option<String>> {
        let host = url.host().filter(|_| url.scheme_str() == Some("https"));
        let host = host.ok_or_else(|| refuse(SOURCE_FAILED, "only https:// is allowed"))?;
        let broken = |action: &'static str| {
            let host = host.to_owned();
            move |error: &dyn std::fmt::Display| {
                refuse(SOURCE_FAILED, format!("{host}: {action}: {error}"))
            }
        };
        let late = |action: &'static str| {
            let broken = broken(action);
            move |_elapsed| broken(&"no answer in time")
        };
        let connect = async {
            let stream = TcpStream::connect((host, url.port_u16().unwrap_or(443))).await?;
            let name = ServerName::try_from(host.to_owned()).map_err(io::Error::other)?;
            self.tls.connect(name, stream).await
        };
        let stream = timeout(CONNECT_TIMEOUT, connect)
            .await
            .map_err(late("cannot connect"))?
            .map_err(|error| broken("cannot connect")(&error))?;
        let (mut sender, connection) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
            .await
            .map_err(|error| broken("the request failed")(&error))?;
        // Ends with the last request, or when this function returns early.
        let _driver = AbortOnDrop(tokio::spawn(async move {
            if let Err(error) = connection.await {
                log::debug!("Download connection ended: {error}");
            }
        }));
        let authority = url.authority().map_or(host, |authority| authority.as_str());
        let request = Request::get(url.path_and_query().map_or("/", |path| path.as_str()))
            .header(HOST, authority);
        let request = if host == "api.github.com" {
            request.header(hyper::header::USER_AGENT, "RustHost")
        } else {
            request
        };
        let request = request
            .body(Empty::<Bytes>::new())
            .map_err(|error| broken("the request failed")(&error))?;
        let mut response = timeout(IDLE_TIMEOUT, sender.send_request(request))
            .await
            .map_err(late("the request failed"))?
            .map_err(|error| broken("the request failed")(&error))?;
        if response.status().is_redirection() {
            let location = response.headers().get(LOCATION);
            return location
                .and_then(|location| location.to_str().ok())
                .map(|location| Some(location.to_owned()))
                .ok_or_else(|| refuse(SOURCE_FAILED, format!("{host}: broken redirect")));
        }
        if response.status() == StatusCode::NOT_FOUND && url == super::github::latest().as_str() {
            return Err(refuse(
                SOURCE_FAILED,
                "no stable official plugin release is available on GitHub",
            ));
        }
        if response.status() != StatusCode::OK {
            return Err(refuse(
                SOURCE_FAILED,
                format!("{host} answered {}", response.status()),
            ));
        }
        let mut received = 0_u64;
        while let Some(frame) = timeout(IDLE_TIMEOUT, response.frame())
            .await
            .map_err(late("the download stopped"))?
        {
            let frame = frame.map_err(|error| broken("the download stopped")(&error))?;
            let Some(data) = frame.data_ref() else {
                continue;
            };
            received = received.saturating_add(u64::try_from(data.len()).unwrap_or(u64::MAX));
            if received > max {
                return Err(refuse(
                    SOURCE_FAILED,
                    format!("{host}: the file is larger than announced or allowed"),
                ));
            }
            output
                .write_all(data)
                .map_err(failed("The download could not be saved"))?;
            progress(received);
        }
        Ok(None)
    }
}

/// A redirect may be complete, or a path on the same server.
fn follow(from: &Uri, location: &str) -> Result<Uri> {
    let target = match (location.starts_with('/'), from.authority()) {
        (true, Some(authority)) => format!("https://{authority}{location}"),
        _ => location.to_owned(),
    };
    target
        .parse()
        .map_err(|_invalid| refuse(SOURCE_FAILED, "the server redirects to an invalid address"))
}

struct AbortOnDrop(tokio::task::JoinHandle<()>);

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}
