//! Connection-wide progress and independent blocked-write deadlines.
use std::{
    future::Future,
    io,
    pin::Pin,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    task::{Context, Poll},
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    time::{Instant, Sleep},
};

/// Long downloads are allowed, but trickle traffic cannot retain a slot forever.
pub const MAX_CONNECTION_AGE: Duration = Duration::from_hours(24);
pub const TRANSFER_IDLE: Duration = Duration::from_secs(60);

type Deadline = Option<Pin<Box<Sleep>>>;

pub struct ProgressStream<S> {
    inner: S,
    progress: Arc<AtomicU64>,
    write_timeout: Duration,
    write_deadline: Deadline,
    flush_deadline: Deadline,
    shutdown_deadline: Deadline,
}

impl<S> ProgressStream<S> {
    pub const fn new(inner: S, progress: Arc<AtomicU64>, write_timeout: Duration) -> Self {
        Self {
            inner,
            progress,
            write_timeout,
            write_deadline: None,
            flush_deadline: None,
            shutdown_deadline: None,
        }
    }

    fn write_result<T>(
        timeout: Duration,
        deadline: &mut Deadline,
        cx: &mut Context<'_>,
        result: Poll<io::Result<T>>,
    ) -> Poll<io::Result<T>> {
        if result.is_ready() {
            *deadline = None;
            return result;
        }
        let timer = deadline.get_or_insert_with(|| Box::pin(tokio::time::sleep(timeout)));
        if timer.as_mut().poll(cx).is_ready() {
            // Clear the spent timer so a caller that retries after a transient
            // timeout gets a fresh deadline instead of failing immediately.
            *deadline = None;
            Poll::Ready(Err(timed_out()))
        } else {
            Poll::Pending
        }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for ProgressStream<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let before = buf.filled().len();
        let result = Pin::new(&mut self.inner).poll_read(cx, buf);
        if buf.filled().len() > before {
            self.progress.fetch_add(1, Ordering::Relaxed);
        }
        result
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for ProgressStream<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let result = Pin::new(&mut self.inner).poll_write(cx, buf);
        if matches!(result, Poll::Ready(Ok(n)) if n > 0) {
            self.progress.fetch_add(1, Ordering::Relaxed);
        }
        Self::write_result(self.write_timeout, &mut self.write_deadline, cx, result)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let result = Pin::new(&mut self.inner).poll_flush(cx);
        Self::write_result(self.write_timeout, &mut self.flush_deadline, cx, result)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let result = Pin::new(&mut self.inner).poll_shutdown(cx);
        Self::write_result(self.write_timeout, &mut self.shutdown_deadline, cx, result)
    }
}

fn timed_out() -> io::Error {
    io::Error::new(
        io::ErrorKind::TimedOut,
        "connection made no progress before deadline",
    )
}

/// Poll both directions as one operation: active downloads do not require any
/// additional upload bytes. The timer lives outside the I/O polls, so it also
/// wakes a driver that is blocked on a response body or socket backpressure.
pub async fn with_idle_timeout<F: Future>(
    future: F,
    progress: Arc<AtomicU64>,
    idle: Duration,
) -> io::Result<F::Output> {
    let future = std::pin::pin!(future);
    let mut future = future;
    let mut last = progress.load(Ordering::Relaxed);
    let timer = tokio::time::sleep(idle);
    let mut timer = std::pin::pin!(timer);
    std::future::poll_fn(|cx| {
        let result = future.as_mut().poll(cx);
        if let Poll::Ready(output) = result {
            return Poll::Ready(Ok(output));
        }
        let current = progress.load(Ordering::Relaxed);
        if current != last {
            last = current;
            timer.as_mut().reset(Instant::now() + idle);
        }
        if timer.as_mut().poll(cx).is_ready() {
            Poll::Ready(Err(timed_out()))
        } else {
            Poll::Pending
        }
    })
    .await
}

#[cfg(test)]
mod tests {
    use super::{AtomicU64, Duration, ProgressStream, io};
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
}
