//! One connection of a browser.

use std::{
    convert::Infallible,
    net::IpAddr,
    sync::{Arc, atomic::AtomicU64},
    time::Duration,
};

use hyper::{Request, body::Incoming, server::conn::http1, service::service_fn};
use hyper_util::rt::{TokioIo, TokioTimer};
use tokio::{
    io::{AsyncRead, AsyncWrite},
    net::TcpStream,
};
use tokio_rustls::TlsAcceptor;

use super::{Admin, policy::Entrance, router};
use crate::host::runtime::{
    shutdown::Shutdown,
    transfer::{ProgressStream, with_idle_timeout},
};

const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
const HEADER_TIMEOUT: Duration = Duration::from_secs(20);
/// Without a byte in either direction.
const IDLE_TIMEOUT: Duration = Duration::from_secs(60);
const MAX_HEADER_BYTES: usize = 16 * 1024;

pub async fn serve(
    stream: TcpStream,
    peer: IpAddr,
    acceptor: Option<TlsAcceptor>,
    admin: Arc<Admin>,
    entrance: Arc<Entrance>,
    mut shutdown: Shutdown,
) {
    let Some(acceptor) = acceptor else {
        drive(stream, peer, admin, entrance, shutdown).await;
        return;
    };
    let accepted = tokio::select! {
        biased;
        _ = shutdown.wait() => return,
        accepted = tokio::time::timeout(HANDSHAKE_TIMEOUT, acceptor.accept(stream)) => accepted,
    };
    if let Ok(Ok(stream)) = accepted {
        drive(stream, peer, admin, entrance, shutdown).await;
    } else {
        log::debug!("Administration page: TLS handshake failed");
    }
}

async fn drive<S>(
    stream: S,
    peer: IpAddr,
    admin: Arc<Admin>,
    entrance: Arc<Entrance>,
    mut shutdown: Shutdown,
) where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let progress = Arc::new(AtomicU64::new(0));
    let stream = ProgressStream::new(stream, Arc::clone(&progress), IDLE_TIMEOUT);
    let service = service_fn(move |request: Request<Incoming>| {
        let (admin, entrance) = (Arc::clone(&admin), Arc::clone(&entrance));
        async move { Ok::<_, Infallible>(router::answer(&admin, &entrance, peer, request).await) }
    });
    let connection = http1::Builder::new()
        .header_read_timeout(HEADER_TIMEOUT)
        .timer(TokioTimer::new())
        .max_buf_size(MAX_HEADER_BYTES)
        .serve_connection(TokioIo::new(stream), service);
    let connection = async {
        tokio::pin!(connection);
        tokio::select! {
            biased;
            _ = shutdown.wait() => {
                connection.as_mut().graceful_shutdown();
                connection.await
            }
            ended = connection.as_mut() => ended,
        }
    };
    if !matches!(
        with_idle_timeout(connection, progress, IDLE_TIMEOUT).await,
        Ok(Ok(()))
    ) {
        log::debug!("Administration page: a connection ended early");
    }
}
