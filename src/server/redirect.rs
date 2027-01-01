//! # HTTP → HTTPS Redirect Server
//! A lightweight HTTP/1.1 listener that issues permanent `301` redirects to
//! the HTTPS equivalent of every incoming request.  Activated when
//! `[tls] redirect_http = true` in `settings.toml`.
//!
//! This server intentionally does **no** file serving.  Its only job is to
//! send a one-line redirect and close the connection.  The implementation is
//! bare `tokio::net` + manual HTTP/1.1 to keep the binary impact minimal —
//! it never allocates a hyper connection or reads the full request body.

use std::{fmt::Write as _, net::IpAddr, sync::Arc, time::Duration};

use super::{
    admission::{AdmissionRejection, admit_connection},
    listeners::{
        BindResult, ListenerContext, accept_connections, bind, bind_failed, finish_listener,
    },
};
use tokio::{io::AsyncWriteExt as _, task::JoinSet};

use crate::host::runtime::{
    shutdown::{ServiceOutcome, deadline},
    status::{ListenerRole, ListenerStatus},
};

const MAX_HEADER_BYTES: usize = 16 * 1024;
const HEADER_READ_LIMIT: u64 = 16 * 1024 + 1;
const HEADER_READ_TIMEOUT: Duration = Duration::from_secs(5);

enum ReadOutcome {
    Ready { path: String, host: HostHeader },
    HeaderTooLarge,
    Malformed,
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum HostHeader {
    Missing,
    Valid(String),
    Invalid,
}

/// Host names a redirect may send a visitor to.
///
/// A redirect copies the request's `Host` into `Location`, so any name that the
/// HTTPS certificate does not cover is refused rather than reflected.
pub struct AllowedHosts(Vec<String>);

impl AllowedHosts {
    /// Loopback, the bind address, and the names in the certificate.
    pub fn new(bind: IpAddr, certificate_names: &[String]) -> Self {
        let mut hosts = vec![
            "localhost".to_owned(),
            "127.0.0.1".to_owned(),
            "[::1]".to_owned(),
            redirect_host_for(bind),
        ];
        hosts.extend(certificate_names.iter().map(|name| {
            name.parse()
                .map_or_else(|_name| name.clone(), redirect_host_for)
        }));
        Self(hosts)
    }

    /// `*.example.com` covers exactly one more label, as in the certificate.
    fn contains(&self, host: &str) -> bool {
        let parent = host.split_once('.').map(|(_label, parent)| parent);
        self.0.iter().any(|allowed| {
            allowed == host
                || parent.is_some_and(|parent| allowed.strip_prefix("*.") == Some(parent))
        })
    }
}

/// Redirect every plain-HTTP request to the HTTPS listener on `tls_port`.
///
/// This reads one request head by hand: it never needs a body or keep-alive, so
/// a full HTTP connection would add nothing.
pub async fn serve(
    context: ListenerContext,
    tls_port: u16,
    allowed_hosts: AllowedHosts,
    ready: impl FnOnce(BindResult),
) -> ServiceOutcome {
    let role = ListenerRole::Redirect;
    let ListenerContext {
        config: settings,
        state,
        mut shutdown,
        budget,
        metrics: _,
        data_dir: _,
        site_watch: _,
        gate: _,
        visitors: _,
    } = context;
    let grace = Duration::from_secs(settings.server.shutdown_grace_secs);
    let bind_addr = settings.server.bind;
    let max_per_ip = settings.server.max_connections_per_ip;
    state.set_listener(role, ListenerStatus::Starting);
    let (listener, address) = match bind(role, &settings) {
        Ok(bound) => bound,
        Err(error) => return bind_failed(role, &state, ready, &error),
    };
    state.set_listener(role, ListenerStatus::Listening(address));
    ready(Ok(address));
    log::info!("HTTP redirect listener listening on {address} → HTTPS port {tls_port}");
    let mut tasks = JoinSet::new();
    let allowed_hosts = Arc::new(allowed_hosts);
    let result = accept_connections(
        &listener,
        role.label(),
        &mut tasks,
        &mut shutdown,
        |mut stream, peer, tasks| {
            let peer_ip = peer.ip();
            let admission = match admit_connection(
                &budget.semaphore,
                &budget.per_ip_map,
                peer_ip,
                max_per_ip,
            ) {
                Ok(admission) => admission,
                Err(AdmissionRejection::PerIpLimit { limit }) => {
                    log::warn!("Per-IP limit ({limit}) reached; dropping redirect connection");
                    return;
                }
                Err(AdmissionRejection::GlobalLimit) => {
                    log::warn!("Connection limit reached; rejecting redirect connection");
                    return;
                }
            };
            let allowed_hosts = Arc::clone(&allowed_hosts);
            tasks.spawn(async move {
                let _admission = admission;
                if let Err(error) =
                    handle_redirect_connection(&mut stream, bind_addr, tls_port, &allowed_hosts)
                        .await
                {
                    log::debug!("Redirect response failed ({:?})", error.kind());
                }
            });
        },
    )
    .await;
    drop(listener);
    match result {
        Ok(started) => finish_listener(role, &state, &mut tasks, deadline(started, grace)).await,
        Err(error) => {
            let message = format!("HTTP redirect accept failed: {error}");
            state.set_listener(role, ListenerStatus::Failed(message.clone()));
            ServiceOutcome::Failed(message)
        }
    }
}

/// Read the `Host` header and request path from `stream`, then emit a `301`.
///
/// Drop incomplete requests and report response write failures to the caller.
async fn handle_redirect_connection(
    stream: &mut tokio::net::TcpStream,
    bind_addr: IpAddr,
    https_port: u16,
    allowed_hosts: &AllowedHosts,
) -> std::io::Result<()> {
    use tokio::io::BufReader;
    use tokio::io::{AsyncBufReadExt as _, AsyncReadExt as _};

    let read_result = tokio::time::timeout(HEADER_READ_TIMEOUT, async {
        // Scope the BufReader so the &mut borrow of stream is released before
        // the write below. Rust's borrow checker requires this.
        // Bound the underlying read before read_line can grow its String.
        let mut reader = BufReader::new((&mut *stream).take(HEADER_READ_LIMIT));
        let mut total = 0usize;
        let mut host = HostHeader::Missing;

        let mut request_line = String::new();
        match reader.read_line(&mut request_line).await {
            Ok(n) if n > 0 => {
                total = total.saturating_add(n);
                if total > MAX_HEADER_BYTES {
                    return ReadOutcome::HeaderTooLarge;
                }
                if request_line.split_whitespace().nth(1).is_none() {
                    return ReadOutcome::Malformed;
                }
            }
            _ => return ReadOutcome::Malformed,
        }

        let path = request_line
            .split_whitespace()
            .nth(1)
            .map_or_else(|| "/".to_owned(), sanitize_path);

        let mut line = String::new();
        loop {
            line.clear();
            match reader.read_line(&mut line).await {
                Ok(0) | Err(_) => return ReadOutcome::Malformed,
                Ok(n) => {
                    total = total.saturating_add(n);
                    if total > MAX_HEADER_BYTES {
                        return ReadOutcome::HeaderTooLarge;
                    }
                    let trimmed = line.trim();
                    if trimmed.is_empty() {
                        break;
                    }
                    if let Some((name, value)) = trimmed.split_once(':')
                        && name.eq_ignore_ascii_case("host")
                    {
                        host = match (&host, parse_host_header(value)) {
                            (HostHeader::Missing, Ok(parsed)) => HostHeader::Valid(parsed),
                            _ => HostHeader::Invalid,
                        };
                    }
                }
            }
        }

        ReadOutcome::Ready { path, host }
    })
    .await;

    let (path, host) = match read_result {
        Ok(ReadOutcome::Ready { path, host }) => (path, host),
        Ok(ReadOutcome::HeaderTooLarge) => {
            log::warn!(
                "Rejected redirect request with oversized headers \
                 (limit: {MAX_HEADER_BYTES} bytes)"
            );
            return write_status_response(stream, 431, "Request Header Fields Too Large", None)
                .await;
        }
        Ok(ReadOutcome::Malformed) | Err(_) => return Ok(()),
    };

    let Ok(host) = validated_redirect_host(host, bind_addr, allowed_hosts) else {
        log::warn!("Rejected redirect request with invalid Host header");
        return write_status_response(stream, 400, "Bad Request", None).await;
    };

    let location = if https_port == 443 {
        format!("https://{host}{path}")
    } else {
        format!("https://{host}:{https_port}{path}")
    };

    write_status_response(stream, 301, "Moved Permanently", Some(&location)).await
}

fn redirect_host_for(bind_addr: IpAddr) -> String {
    match bind_addr {
        IpAddr::V4(addr) if addr.is_unspecified() => "127.0.0.1".to_owned(),
        IpAddr::V4(addr) => addr.to_string(),
        IpAddr::V6(addr) if addr.is_unspecified() => "[::1]".to_owned(),
        IpAddr::V6(addr) => format!("[{addr}]"),
    }
}

/// Keep only the path+query portion of a request target.
///
/// Rejects `*` and `http://…` absolute forms — a well-behaved client behind
/// a redirect server should only send origin-form requests.
fn sanitize_path(raw: &str) -> String {
    // Only accept origin-form: starts with '/'.  Anything else becomes "/".
    if raw.starts_with('/') {
        // Reject characters that would break the `Location` header.
        raw.chars()
            .filter(|c| !matches!(c, '\r' | '\n' | ' '))
            .collect()
    } else {
        "/".into()
    }
}

fn parse_host_header(raw: &str) -> Result<String, ()> {
    let host = raw.trim();
    if host.is_empty()
        || !host.is_ascii()
        || host
            .chars()
            .any(|c| c.is_ascii_control() || matches!(c, '/' | '\\' | '@'))
    {
        return Err(());
    }

    if let Some(literal) = host.strip_prefix('[') {
        let (core, remainder) = literal.split_once(']').ok_or(())?;
        if !remainder.is_empty() {
            let Some(port) = remainder.strip_prefix(':') else {
                return Err(());
            };
            parse_host_port(port)?;
        }
        let ip = core.parse::<std::net::Ipv6Addr>().map_err(|_error| ())?;
        return Ok(format!("[{ip}]"));
    }

    let name = match host.rsplit_once(':') {
        Some((candidate, port)) if !candidate.contains(':') => {
            parse_host_port(port)?;
            candidate
        }
        _ => host,
    };

    if name.is_empty()
        || !name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-'))
    {
        return Err(());
    }

    if let Ok(ip) = name.parse::<std::net::Ipv4Addr>() {
        return Ok(ip.to_string());
    }

    Ok(name.trim_end_matches('.').to_ascii_lowercase())
}

fn parse_host_port(raw: &str) -> Result<u16, ()> {
    if raw.is_empty() || !raw.chars().all(|c| c.is_ascii_digit()) {
        return Err(());
    }
    let port = raw.parse::<u16>().map_err(|_error| ())?;
    if port == 0 {
        return Err(());
    }
    Ok(port)
}

fn validated_redirect_host(
    host: HostHeader,
    bind_addr: IpAddr,
    allowed_hosts: &AllowedHosts,
) -> Result<String, ()> {
    let candidate = match host {
        HostHeader::Missing => redirect_host_for(bind_addr),
        HostHeader::Valid(host) => host,
        HostHeader::Invalid => return Err(()),
    };
    if allowed_hosts.contains(&candidate) {
        Ok(candidate)
    } else {
        Err(())
    }
}

async fn write_status_response(
    stream: &mut tokio::net::TcpStream,
    status: u16,
    reason: &str,
    location: Option<&str>,
) -> std::io::Result<()> {
    let mut response = format!(
        "HTTP/1.1 {status} {reason}\r\n\
         Content-Length: 0\r\n\
         Connection: close\r\n"
    );
    if let Some(location) = location {
        write!(response, "Location: {location}\r\n").map_err(std::io::Error::other)?;
    }
    response.push_str("\r\n");

    tokio::time::timeout(Duration::from_secs(10), async {
        stream.write_all(response.as_bytes()).await?;
        stream.flush().await
    })
    .await
    .map_err(|e| std::io::Error::new(std::io::ErrorKind::TimedOut, e))?
}

#[cfg(test)]
#[path = "../tests/unit/server/redirect.rs"]
mod tests;
