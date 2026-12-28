use super::{AsyncWrite, AtomicU64, Context, Duration, Pin, Poll, ProgressStream, io};
use std::sync::Arc;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _, duplex};

#[tokio::test]
async fn blocked_write_times_out_and_can_be_retried() -> io::Result<()> {
    let (writer, mut reader) = duplex(1);
    let mut stream = ProgressStream::new(
        writer,
        Arc::new(AtomicU64::new(0)),
        Duration::from_millis(10),
    );
    stream.write_all(b"a").await?;
    let blocked = tokio::time::timeout(Duration::from_secs(2), stream.write_all(b"b")).await?;
    assert!(matches!(blocked, Err(error) if error.kind() == io::ErrorKind::TimedOut));
    assert_eq!(reader.read_u8().await?, b'a');
    stream.write_all(b"b").await?;
    stream.shutdown().await?;
    assert_eq!(reader.read_u8().await?, b'b');
    Ok(())
}

/// Takes every write, but is never flushed, like TLS on a slow connection.
struct NeverFlushed;

impl AsyncWrite for NeverFlushed {
    fn poll_write(
        self: Pin<&mut Self>,
        _: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Poll::Ready(Ok(buf.len()))
    }
    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Pending
    }
    fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Pending
    }
}

/// Detects a steady download that ends because its flush was never complete,
/// and a flush that may wait forever once nothing is taken any more.
#[tokio::test(start_paused = true)]
async fn taken_bytes_keep_an_unfinished_flush_alive() -> io::Result<()> {
    let limit = Duration::from_secs(60);
    let mut stream = ProgressStream::new(NeverFlushed, Arc::new(AtomicU64::new(0)), limit);
    for _ in 0..5 {
        stream.write_all(b"data").await?;
        let flush = tokio::time::timeout(limit / 2, stream.flush()).await;
        assert!(flush.is_err(), "the flush ended early");
    }
    let stalled = stream.flush().await.map_err(|error| error.kind());
    assert_eq!(stalled, Err(io::ErrorKind::TimedOut));
    Ok(())
}
