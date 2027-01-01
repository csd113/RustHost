use std::{io, sync::Arc, time::Duration};

use tokio::{
    io::{AsyncReadExt as _, AsyncWriteExt as _, DuplexStream, duplex},
    sync::watch,
    task::JoinHandle,
    time::{Instant, sleep},
};

use super::{
    super::response_tests::handler, HEADER_READ_TIMEOUT, MAX_REQUEST_BUFFER_BYTES, PrefixedStream,
    handle, preflight_initial_headers,
};
use crate::{
    host::{
        config::Config,
        runtime::{metrics::Metrics, shutdown::Shutdown},
    },
    test_support::TestSite,
};

type TestResult = Result<(), Box<dyn std::error::Error>>;

const REQUEST: &[u8] = b"GET /file.txt HTTP/1.1\r\nHost: localhost\r\n\r\n";

#[tokio::test]
async fn replays_a_split_terminator_and_pipelined_bytes_once() -> io::Result<()> {
    let mut request = vec![b'a'; 4094];
    request.extend_from_slice(b"\r\n\r\nnext request");
    let (mut client, mut server) = duplex(request.len());
    client.write_all(&request).await?;
    client.shutdown().await?;
    let prefix = preflight_initial_headers(&mut server)
        .await?
        .ok_or_else(|| io::Error::other("split header was rejected"))?;
    let mut stream = PrefixedStream::new(prefix, server);
    let mut replayed = vec![0; 3];
    stream.read_exact(&mut replayed).await?;
    stream.read_to_end(&mut replayed).await?;
    assert_eq!(replayed, request);
    Ok(())
}

#[tokio::test]
async fn header_limit_includes_the_terminator() -> io::Result<()> {
    for size in [MAX_REQUEST_BUFFER_BYTES, MAX_REQUEST_BUFFER_BYTES + 1] {
        let (mut client, mut server) = duplex(size);
        let mut request = vec![b'a'; size.saturating_sub(4)];
        request.extend_from_slice(b"\r\n\r\n");
        client.write_all(&request).await?;
        client.shutdown().await?;
        let prefix = preflight_initial_headers(&mut server).await?;
        drop(server);
        if size == MAX_REQUEST_BUFFER_BYTES {
            assert_eq!(prefix, Some(request));
        } else {
            assert!(prefix.is_none());
            let mut response = String::new();
            client.read_to_string(&mut response).await?;
            assert!(response.starts_with("HTTP/1.1 431 "));
        }
    }
    Ok(())
}

/// What a visitor can leave unread, like the buffers of a socket.
const UNREAD: usize = 1024;
const PAUSE: Duration = Duration::from_secs(12);

struct Visit {
    visitor: DuplexStream,
    serving: JoinHandle<crate::Result<()>>,
    // Without it, the connection would shut down.
    _signal: watch::Sender<bool>,
}

fn visit(site: &TestSite, config: &Config) -> crate::Result<Visit> {
    let (visitor, stream) = duplex(UNREAD);
    let (signal, receiver) = watch::channel(false);
    let handler = handler(site, config)?;
    let shutdown = Shutdown::from_receiver(receiver);
    let serving = tokio::spawn(handle(stream, handler, Arc::new(Metrics::new()), shutdown));
    Ok(Visit {
        visitor,
        serving,
        _signal: signal,
    })
}

/// Detects a response that is cut off because its visitor reads slowly, whether
/// the rest is still on disk or already waits in a buffer.
#[tokio::test(start_paused = true)]
async fn a_visitor_who_pauses_gets_every_byte() -> TestResult {
    let site = TestSite::new()?;
    // Small enough to be buffered as a whole, and far too large for that.
    for size in [10_000_usize, 1_000_000] {
        let content: String = ('a'..='z').cycle().take(size).collect();
        site.write("file.txt", &content)?;
        let mut visit = visit(&site, &Config::default())?;
        let visitor = &mut visit.visitor;
        // The second time shows that the connection is still in order.
        for _ in 0..2 {
            visitor.write_all(REQUEST).await?;
            let mut answer = Vec::new();
            while !answer.ends_with(b"\r\n\r\n") {
                answer.push(visitor.read_u8().await?);
            }
            assert!(answer.starts_with(b"HTTP/1.1 200 "));
            let mut body = vec![0; size];
            let (first, rest) = body.split_at_mut(size / 2);
            sleep(PAUSE).await;
            visitor.read_exact(first).await?;
            sleep(PAUSE).await;
            visitor.read_exact(rest).await?;
            assert!(body == content.as_bytes(), "{size} bytes were changed");
        }
        // Waiting for a request has its own, short limit.
        let idle = Instant::now();
        assert_eq!(visitor.read(&mut [0]).await?, 0);
        assert!(idle.elapsed() <= HEADER_READ_TIMEOUT * 2);
    }
    Ok(())
}

/// Detects a visitor who takes nothing and keeps the connection, one who is
/// treated as if the request was wrong, and a setting that has no effect.
#[tokio::test(start_paused = true)]
async fn a_visitor_who_takes_nothing_loses_the_connection() -> TestResult {
    let site = TestSite::new()?;
    let mut config = Config::default();
    for (size, seconds) in [(10_000, 60), (1_000_000, 60), (1_000_000, 20)] {
        site.write("file.txt", &"a".repeat(size))?;
        config.server.response_idle_secs = seconds;
        let mut visit = visit(&site, &config)?;
        visit.visitor.write_all(REQUEST).await?;
        let start = Instant::now();
        visit.serving.await??;
        assert_eq!(start.elapsed().as_secs(), seconds, "{size} bytes");
        let mut answer = Vec::new();
        visit.visitor.read_to_end(&mut answer).await?;
        assert_eq!(answer.len(), UNREAD);
    }
    Ok(())
}

/// Detects a longer limit for responses that also lets visitors take longer to
/// send a request.
#[tokio::test(start_paused = true)]
async fn slow_requests_still_end_early() -> TestResult {
    let site = TestSite::new()?;
    site.write("file.txt", "content")?;
    let (mut idle, mut server) = duplex(1024);
    assert!(preflight_initial_headers(&mut server).await?.is_none());
    drop(server);
    let mut answer = Vec::new();
    assert_eq!(idle.read_to_end(&mut answer).await?, 0);
    let mut visit = visit(&site, &Config::default())?;
    visit.visitor.write_all(REQUEST).await?;
    while !answer.ends_with(b"content") {
        answer.push(visit.visitor.read_u8().await?);
    }
    // One byte a second is progress, but not a request.
    let start = Instant::now();
    for byte in REQUEST {
        if visit.visitor.write_u8(*byte).await.is_err() {
            break;
        }
        sleep(Duration::from_secs(1)).await;
    }
    assert!(start.elapsed() <= HEADER_READ_TIMEOUT + Duration::from_secs(1));
    Ok(())
}
