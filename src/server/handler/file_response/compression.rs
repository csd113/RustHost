//! Live-compression limits and response streaming.

use std::{
    sync::{Arc, OnceLock},
    task::{Poll, ready},
};

use futures::{TryStreamExt as _, stream};
use http_body_util::{BodyExt as _, StreamBody};
use tokio::{
    io::{AsyncRead, AsyncReadExt as _},
    sync::Semaphore,
};
use tokio_util::{io::ReaderStream, sync::PollSemaphore};

use super::encoding::Encoding;
use super::{BoxBody, identity_reader_body};

const LIVE_COMPRESSION_CPU_NUMERATOR: usize = 3;
const LIVE_COMPRESSION_CPU_DENOMINATOR: usize = 4;

/// Live compression is CPU-bound and runs on the async runtime's worker
/// threads. Reserve a quarter of the available parallelism so unrelated
/// requests retain service capacity while large compressed responses are built.
fn live_compression_semaphore() -> &'static Arc<Semaphore> {
    static SEMAPHORE: OnceLock<Arc<Semaphore>> = OnceLock::new();
    SEMAPHORE.get_or_init(|| {
        let limit = std::thread::available_parallelism()
            .map_or(1, |count| {
                count.get().saturating_mul(LIVE_COMPRESSION_CPU_NUMERATOR)
                    / LIVE_COMPRESSION_CPU_DENOMINATOR
            })
            .max(1);
        log::info!("Live compression concurrency limit: {limit}");
        Arc::new(Semaphore::new(limit))
    })
}

pub(super) fn available() -> bool {
    live_compression_semaphore().available_permits() > 0
}

fn reader_body(reader: impl AsyncRead + Send + Sync + Unpin + 'static) -> BoxBody {
    let mut permits = PollSemaphore::new(Arc::clone(live_compression_semaphore()));
    let mut encoded = ReaderStream::new(reader);
    // Limit encoder work only. Release the permit before waiting for disk
    // input or handing a frame to a potentially slow network writer.
    let frames = stream::poll_fn(move |cx| {
        let Some(_permit) = ready!(permits.poll_acquire(cx)) else {
            return Poll::Ready(Some(Err(std::io::Error::other("Compression stopped"))));
        };
        futures::StreamExt::poll_next_unpin(&mut encoded, cx)
    });
    StreamBody::new(frames.map_ok(hyper::body::Frame::data)).boxed()
}

/// Read up to `len` bytes from `file`, compressing according to `encoding`.
///
/// The `len` cap respects identity Range requests — only the requested slice is read.
pub(super) fn stream_body(file: tokio::fs::File, len: u64, encoding: Encoding) -> BoxBody {
    let handle = file.take(len);

    match encoding {
        Encoding::Brotli => {
            use async_compression::tokio::bufread::BrotliEncoder;
            use tokio::io::BufReader;
            reader_body(BrotliEncoder::new(BufReader::new(handle)))
        }
        Encoding::Gzip => {
            use async_compression::tokio::bufread::GzipEncoder;
            use tokio::io::BufReader;
            reader_body(GzipEncoder::new(BufReader::new(handle)))
        }
        Encoding::Identity => identity_reader_body(handle),
    }
}

pub(super) const fn encoding_header(encoding: Encoding) -> Option<&'static str> {
    match encoding {
        Encoding::Brotli => Some("br"),
        Encoding::Gzip => Some("gzip"),
        Encoding::Identity => None,
    }
}
