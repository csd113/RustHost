//! Initial request headers and the Hyper HTTP/1.1 connection driver.

use std::{
    error::Error as _,
    io::Cursor,
    sync::{Arc, atomic::AtomicU64},
    time::Duration,
};

use http_body_util::BodyExt as _;
use hyper::{Request, StatusCode};
use hyper_util::rt::{TokioIo, TokioTimer};
use tokio::io::{AsyncRead, AsyncReadExt as _, AsyncWrite};

use super::{
    HandlerConfig,
    routes::{RouteConfig, route},
};
use crate::{
    Result,
    runtime::{
        metrics::SharedMetrics,
        shutdown::Shutdown,
        transfer::{MAX_CONNECTION_AGE, ProgressStream, with_idle_timeout},
    },
};

const MAX_REQUEST_BUFFER_BYTES: usize = 16 * 1024;
/// For the headers of a request, and for the wait until the next one.
const HEADER_READ_TIMEOUT: Duration = Duration::from_secs(5);
const REJECTED_HEADER_DRAIN_TIMEOUT: Duration = Duration::from_millis(100);
const MAX_REJECTED_HEADER_DRAIN_BYTES: u64 = 64 * 1024;

/// Serve one HTTP connection to completion.
///
/// Uses [`hyper`]'s HTTP/1.1 connection loop with keep-alive enabled.
///
/// # Errors
///
/// Propagates I/O errors from hyper's connection driver.
pub async fn handle<S>(
    stream: S,
    config: HandlerConfig,
    metrics: SharedMetrics,
    mut shutdown: Shutdown,
) -> Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let response_idle = config.response_idle;
    let progress = Arc::new(AtomicU64::new(0));
    let mut stream = ProgressStream::new(stream, Arc::clone(&progress), response_idle);
    let prefetched = tokio::select! {
        biased;
        _ = shutdown.wait() => return Ok(()),
        result = preflight_initial_headers(&mut stream) => result?,
    };
    let Some(prefetched) = prefetched else {
        return Ok(());
    };
    let cfg = Arc::new(config);
    let working = Arc::clone(&progress);

    let io = TokioIo::new(PrefixedStream::new(prefetched, stream));

    let mut builder = hyper::server::conn::http1::Builder::new();
    let connection = builder
        .keep_alive(true)
        .header_read_timeout(HEADER_READ_TIMEOUT)
        .timer(TokioTimer::new())
        .max_buf_size(MAX_REQUEST_BUFFER_BYTES)
        .serve_connection(
            io,
            hyper::service::service_fn(move |req: Request<hyper::body::Incoming>| {
                let cfg = RouteConfig::for_request(&cfg, &working);
                let met = Arc::clone(&metrics);
                let (parts, body) = req.into_parts();
                let req = Request::from_parts(parts, ());
                // Only a route of an application reads the body.
                let body = body.boxed_unsync();
                async move { Ok::<_, std::convert::Infallible>(route(&req, body, &cfg, &met).await) }
            }),
        );
    let connection = async {
        tokio::pin!(connection);
        tokio::select! {
            biased;
            _ = shutdown.wait() => {
                connection.as_mut().graceful_shutdown();
                connection.await
            }
            result = connection.as_mut() => result,
        }
    };
    let served = tokio::time::timeout(
        MAX_CONNECTION_AGE,
        with_idle_timeout(connection, progress, response_idle),
    )
    .await
    .map_err(|e| std::io::Error::new(std::io::ErrorKind::TimedOut, e))?;

    let stalled = served
        .as_ref()
        .map_or(true, |result| result.as_ref().is_err_and(is_stalled));
    if stalled {
        log::debug!("Closed a connection: the visitor stopped taking the response");
        return Ok(());
    }
    match served? {
        Ok(()) => Ok(()),
        Err(error) if error.is_parse_too_large() => {
            log::warn!(
                "Rejected request with oversized headers (limit: {MAX_REQUEST_BUFFER_BYTES} bytes)"
            );
            Ok(())
        }
        Err(error) => Err(crate::AppError::Io(std::io::Error::other(
            error.to_string(),
        ))),
    }
}

/// Whether a write waited too long for the visitor, who sent nothing wrong.
fn is_stalled(error: &hyper::Error) -> bool {
    error
        .source()
        .and_then(|cause| cause.downcast_ref::<std::io::Error>())
        .is_some_and(|cause| cause.kind() == std::io::ErrorKind::TimedOut)
}

struct PrefixedStream<S> {
    prefix: Cursor<Vec<u8>>,
    inner: S,
}

impl<S> PrefixedStream<S> {
    const fn new(prefix: Vec<u8>, inner: S) -> Self {
        Self {
            prefix: Cursor::new(prefix),
            inner,
        }
    }
}

impl<S> AsyncRead for PrefixedStream<S>
where
    S: AsyncRead + Unpin,
{
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        let this = self.as_mut().get_mut();
        let prefix_len = this.prefix.get_ref().len();
        let pos = usize::try_from(this.prefix.position()).unwrap_or(prefix_len);

        if pos < prefix_len {
            return std::pin::Pin::new(&mut this.prefix).poll_read(cx, buf);
        }

        // Prefix fully consumed: release the up-to-16 KB pre-read buffer so it
        // is not pinned for the lifetime of a keep-alive connection.
        if prefix_len != 0 {
            this.prefix = Cursor::new(Vec::new());
        }

        std::pin::Pin::new(&mut this.inner).poll_read(cx, buf)
    }
}

impl<S> AsyncWrite for PrefixedStream<S>
where
    S: AsyncWrite + Unpin,
{
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        std::pin::Pin::new(&mut self.as_mut().get_mut().inner).poll_write(cx, buf)
    }

    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.as_mut().get_mut().inner).poll_flush(cx)
    }

    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.as_mut().get_mut().inner).poll_shutdown(cx)
    }
}

async fn preflight_initial_headers<S>(stream: &mut S) -> std::io::Result<Option<Vec<u8>>>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    if let Ok(result) =
        tokio::time::timeout(HEADER_READ_TIMEOUT, preflight_initial_headers_inner(stream)).await
    {
        result
    } else {
        log::warn!("Timed out reading initial request headers");
        write_simple_response(stream, StatusCode::REQUEST_TIMEOUT, "Request Timeout").await?;
        Ok(None)
    }
}

async fn preflight_initial_headers_inner<S>(stream: &mut S) -> std::io::Result<Option<Vec<u8>>>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let mut buffered = Vec::with_capacity(4096);
    loop {
        // Only the last three old bytes can start a split CRLF terminator.
        let start = buffered.len().saturating_sub(3);
        let n = (&mut *stream).take(4096).read_buf(&mut buffered).await?;
        if n == 0 {
            return Ok(None);
        }

        if let Some(end) = buffered.get(start..).and_then(find_header_end) {
            if start.saturating_add(end) > MAX_REQUEST_BUFFER_BYTES {
                log::warn!(
                    "Rejected request with oversized headers (limit: {MAX_REQUEST_BUFFER_BYTES} bytes)"
                );
                write_simple_response(
                    stream,
                    StatusCode::REQUEST_HEADER_FIELDS_TOO_LARGE,
                    "Request Header Fields Too Large",
                )
                .await?;
                return Ok(None);
            }
            return Ok(Some(buffered));
        }

        if buffered.len() > MAX_REQUEST_BUFFER_BYTES {
            log::warn!(
                "Rejected request with oversized headers (limit: {MAX_REQUEST_BUFFER_BYTES} bytes)"
            );
            write_simple_response(
                stream,
                StatusCode::REQUEST_HEADER_FIELDS_TOO_LARGE,
                "Request Header Fields Too Large",
            )
            .await?;
            drain_rejected_headers(stream, buffered).await;
            return Ok(None);
        }
    }
}

/// Briefly consume the rest of a rejected header block after sending the 431.
///
/// Closing a Winsock connection with unread inbound bytes produces a TCP reset,
/// which can discard the response before the client observes it. The strict
/// time and byte bounds keep this best-effort drain from becoming a slow-client
/// resource sink.
async fn drain_rejected_headers<S>(stream: &mut S, mut scan: Vec<u8>)
where
    S: AsyncRead + Unpin,
{
    let drain = async {
        let mut limited = stream.take(MAX_REJECTED_HEADER_DRAIN_BYTES);
        loop {
            scan.drain(..scan.len().saturating_sub(3));
            if limited.read_buf(&mut scan).await? == 0 || find_header_end(&scan).is_some() {
                return Ok::<(), std::io::Error>(());
            }
        }
    };
    match tokio::time::timeout(REJECTED_HEADER_DRAIN_TIMEOUT, drain).await {
        Ok(Err(_)) => log::debug!("Rejected header drain ended early"),
        Err(_) => log::debug!("Rejected header drain reached its deadline"),
        Ok(Ok(())) => {}
    }
}

fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4)
        .position(|window| window == b"\r\n\r\n")
        .map(|idx| idx.saturating_add(4))
}

async fn write_simple_response<S>(
    stream: &mut S,
    status: StatusCode,
    reason: &str,
) -> std::io::Result<()>
where
    S: AsyncWrite + Unpin,
{
    let response = format!(
        "HTTP/1.1 {} {}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
        status.as_u16(),
        reason
    );
    tokio::io::AsyncWriteExt::write_all(stream, response.as_bytes()).await?;
    tokio::io::AsyncWriteExt::flush(stream).await
}

#[cfg(test)]
#[path = "../../../tests/unit/server/handler/connection.rs"]
mod tests;
