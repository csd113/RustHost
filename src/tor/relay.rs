//! Onion stream admission, forwarding, transfer limits, and drain.

use std::{net::SocketAddr, sync::Arc, time::Duration};

use futures::StreamExt as _;
use tokio::{net::TcpStream, sync::Semaphore, task::JoinSet, time::Instant};
use tor_cell::relaycell::msg::Connected;
use tor_hsservice::StreamRequest;

use crate::runtime::shutdown::{ServiceOutcome, Shutdown, drain_tasks};

const LOCAL_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
const IDLE_TIMEOUT: Duration = Duration::from_secs(60);
const TOR_RELAY_BUFFER_BYTES: usize = 32 * 1024;

pub(super) enum RelayEnd {
    Shutdown(Instant),
    StreamEnded,
}

pub(super) struct Relay {
    permits: Arc<Semaphore>,
    tasks: JoinSet<()>,
}

impl Relay {
    pub(super) fn new(max_connections: usize) -> Self {
        Self {
            permits: Arc::new(Semaphore::new(max_connections)),
            tasks: JoinSet::new(),
        }
    }

    pub(super) async fn forward(
        &mut self,
        requests: &mut (impl futures::Stream<Item = StreamRequest> + Unpin),
        local_addr: SocketAddr,
        shutdown: &mut Shutdown,
    ) -> RelayEnd {
        let end = loop {
            tokio::select! {
                biased;
                started = shutdown.wait() => break RelayEnd::Shutdown(started),
                Some(_) = self.tasks.join_next(), if !self.tasks.is_empty() => {}
                next = requests.next() => match next {
                    Some(request) => self.spawn(request, local_addr),
                    None => break RelayEnd::StreamEnded,
                }
            }
        };
        self.permits.close();
        end
    }

    fn spawn(&mut self, request: StreamRequest, local_addr: SocketAddr) {
        let Ok(permit) = Arc::clone(&self.permits).try_acquire_owned() else {
            return;
        };
        self.tasks.spawn(async move {
            let _permit = permit;
            proxy_stream(request, local_addr).await;
        });
    }

    pub(super) async fn drain(&mut self, deadline: Instant, phase: &str) -> ServiceOutcome {
        drain_tasks(&mut self.tasks, deadline, phase).await
    }
}

async fn proxy_stream(stream_req: StreamRequest, local_addr: SocketAddr) {
    // Connect locally before accepting. Dropping an unaccepted request lets
    // Arti end the stream without exposing a local failure reason to the peer.
    let Ok(Ok(local)) =
        tokio::time::timeout(LOCAL_CONNECT_TIMEOUT, TcpStream::connect(local_addr)).await
    else {
        return;
    };
    let _ = local.set_nodelay(true);
    let Ok(Ok(tor_stream)) = tokio::time::timeout(
        Duration::from_secs(10),
        stream_req.accept(Connected::new_empty()),
    )
    .await
    else {
        return;
    };
    // Do not log or retain per-stream lifecycle or error details.
    let _ = proxy_bidirectional_with_idle_timeout(tor_stream, local, IDLE_TIMEOUT).await;
}

async fn proxy_bidirectional_with_idle_timeout<A, B>(
    stream_a: A,
    stream_b: B,
    idle_timeout: Duration,
) -> std::io::Result<()>
where
    A: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
    B: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    let progress = Arc::new(std::sync::atomic::AtomicU64::new(0));
    let mut stream_a = crate::runtime::transfer::ProgressStream::new(
        stream_a,
        Arc::clone(&progress),
        idle_timeout,
    );
    let mut stream_b = crate::runtime::transfer::ProgressStream::new(
        stream_b,
        Arc::clone(&progress),
        idle_timeout,
    );
    let transfer = tokio::io::copy_bidirectional_with_sizes(
        &mut stream_a,
        &mut stream_b,
        TOR_RELAY_BUFFER_BYTES,
        TOR_RELAY_BUFFER_BYTES,
    );
    tokio::time::timeout(
        crate::runtime::transfer::MAX_CONNECTION_AGE,
        crate::runtime::transfer::with_idle_timeout(transfer, progress, idle_timeout),
    )
    .await
    .map_err(|e| std::io::Error::new(std::io::ErrorKind::TimedOut, e))???;
    Ok(())
}
