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
