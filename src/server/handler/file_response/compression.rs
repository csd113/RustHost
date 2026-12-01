//! Live-compression limits and response streaming.

use std::sync::OnceLock;

use tokio::{
    io::AsyncReadExt as _,
    sync::{Semaphore, SemaphorePermit},
};

use super::encoding::Encoding;
use super::{BoxBody, identity_reader_body, reader_body};

const LIVE_COMPRESSION_CPU_NUMERATOR: usize = 3;
const LIVE_COMPRESSION_CPU_DENOMINATOR: usize = 4;

/// Live compression is CPU-bound and runs on the async runtime's worker
/// threads. Reserve a quarter of the available parallelism so unrelated
/// requests retain service capacity while large compressed responses are built.
fn live_compression_semaphore() -> &'static Semaphore {
    static SEMAPHORE: OnceLock<Semaphore> = OnceLock::new();
    SEMAPHORE.get_or_init(|| {
        let limit = std::thread::available_parallelism()
            .map_or(1, |count| {
                count.get().saturating_mul(LIVE_COMPRESSION_CPU_NUMERATOR)
                    / LIVE_COMPRESSION_CPU_DENOMINATOR
            })
            .max(1);
        log::info!("Live compression concurrency limit: {limit}");
        Semaphore::new(limit)
    })
}

pub(super) async fn acquire_live_compression_permit(
    is_head: bool,
    encoding: Encoding,
) -> std::io::Result<Option<SemaphorePermit<'static>>> {
    if is_head || encoding == Encoding::Identity {
        return Ok(None);
    }
    let permit = live_compression_semaphore()
        .acquire()
        .await
        .map_err(|error| {
            std::io::Error::other(format!("live compression semaphore closed: {error}"))
        })?;
    Ok(Some(permit))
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
