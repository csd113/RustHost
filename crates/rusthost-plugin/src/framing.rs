//! A message is a 4-byte big-endian length and that many bytes of JSON.

use std::io::{self, Read};

use serde::{Serialize, de::DeserializeOwned};

/// Largest message, without its length.
pub const MAX_FRAME_BYTES: usize = 1024 * 1024;

fn invalid(message: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message.into())
}

/// The bytes to send for a message.
///
/// # Errors
/// Fails if the message is larger than [`MAX_FRAME_BYTES`].
pub fn encode(message: &impl Serialize) -> io::Result<Vec<u8>> {
    let body = serde_json::to_vec(message)?;
    let length = u32::try_from(body.len())
        .ok()
        .filter(|_| body.len() <= MAX_FRAME_BYTES)
        .ok_or_else(|| invalid("the message is larger than 1 MiB"))?;
    let mut frame = Vec::with_capacity(body.len().saturating_add(4));
    frame.extend(length.to_be_bytes());
    frame.extend(body);
    Ok(frame)
}

/// Check a received length and return a buffer for the message.
fn buffer(length: [u8; 4]) -> io::Result<Vec<u8>> {
    let length = usize::try_from(u32::from_be_bytes(length)).map_err(io::Error::other)?;
    if length == 0 || length > MAX_FRAME_BYTES {
        return Err(invalid("a message must have 1 byte to 1 MiB"));
    }
    Ok(vec![0; length])
}

/// Never repeats the content, which may be private.
fn decode<T: DeserializeOwned>(body: &[u8]) -> io::Result<T> {
    serde_json::from_slice(body).map_err(|error| {
        invalid(format!(
            "not a valid message: {:?} error at byte {}",
            error.classify(),
            error.column()
        ))
    })
}

/// Read one message, or `None` if the stream ended between messages.
///
/// # Errors
/// Fails for an I/O error, an incomplete or oversized message, or JSON that is
/// not a `T`.
pub fn read<T: DeserializeOwned>(input: &mut impl Read) -> io::Result<Option<T>> {
    let mut length = [0; 4];
    let first = loop {
        match input.read(&mut length) {
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            result => break result?,
        }
    };
    if first == 0 {
        return Ok(None);
    }
    input.read_exact(length.get_mut(first..).unwrap_or_default())?;
    let mut body = buffer(length)?;
    input.read_exact(&mut body)?;
    decode(&body).map(Some)
}

/// Like [`read`], for asynchronous streams. Not cancel safe: a message that was
/// read in part is lost, so give the stream to one task.
///
/// # Errors
/// Fails for an I/O error, an incomplete or oversized message, or JSON that is
/// not a `T`.
#[cfg(feature = "async")]
pub async fn read_async<T: DeserializeOwned>(
    input: &mut (impl tokio::io::AsyncRead + Unpin + Send),
) -> io::Result<Option<T>> {
    use tokio::io::AsyncReadExt as _;

    let mut length = [0; 4];
    let first = input.read(&mut length).await?;
    if first == 0 {
        return Ok(None);
    }
    input
        .read_exact(length.get_mut(first..).unwrap_or_default())
        .await?;
    let mut body = buffer(length)?;
    input.read_exact(&mut body).await?;
    decode(&body).map(Some)
}

/// Send one message and flush.
///
/// # Errors
/// Fails for an I/O error or a message that is too large.
#[cfg(feature = "async")]
pub async fn write_async(
    output: &mut (impl tokio::io::AsyncWrite + Unpin + Send),
    message: &(impl Serialize + Sync),
) -> io::Result<()> {
    use tokio::io::AsyncWriteExt as _;

    let frame = encode(message)?;
    output.write_all(&frame).await?;
    output.flush().await
}
