//! Private byte streams to the host, for forwarding network traffic.

use std::io;

use crate::{
    framing,
    protocol::{StreamOpen, StreamOpened},
};

/// A connected stream: raw bytes in both directions until either side closes.
#[cfg(unix)]
pub type HostStream = tokio::net::UnixStream;
/// A connected stream: raw bytes in both directions until either side closes.
#[cfg(windows)]
pub type HostStream = tokio::net::windows::named_pipe::NamedPipeClient;

/// The right to open streams of one kind while the host keeps the address.
#[derive(Clone)]
pub struct StreamGrant {
    address: String,
    kind: String,
    token: String,
}

impl StreamGrant {
    #[must_use]
    pub const fn new(address: String, kind: String, token: String) -> Self {
        Self {
            address,
            kind,
            token,
        }
    }

    /// Open a new connection, one for each visitor or data flow. Needs a Tokio
    /// runtime with I/O enabled.
    ///
    /// # Errors
    /// Fails if the host refuses, for example because too many are open.
    pub async fn open(&self) -> io::Result<HostStream> {
        let mut stream = connect(&self.address).await?;
        let request = StreamOpen {
            open: self.kind.clone(),
            token: self.token.clone(),
        };
        framing::write_async(&mut stream, &request).await?;
        match framing::read_async(&mut stream).await? {
            Some(StreamOpened { ok: true }) => Ok(stream),
            _ => Err(io::ErrorKind::ConnectionRefused.into()),
        }
    }
}

#[cfg(unix)]
async fn connect(address: &str) -> io::Result<HostStream> {
    HostStream::connect(address).await
}

#[cfg(windows)]
async fn connect(address: &str) -> io::Result<HostStream> {
    use tokio::net::windows::named_pipe::ClientOptions;

    /// `ERROR_PIPE_BUSY`: the host is about to offer the next instance.
    const PIPE_BUSY: i32 = 231;
    const ATTEMPTS: u32 = 50;

    for _ in 0..ATTEMPTS {
        match ClientOptions::new().open(address) {
            Err(error) if error.raw_os_error() == Some(PIPE_BUSY) => {
                tokio::time::sleep(std::time::Duration::from_millis(20)).await;
            }
            result => return result,
        }
    }
    Err(io::ErrorKind::TimedOut.into())
}
