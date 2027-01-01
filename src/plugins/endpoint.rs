//! Private local endpoints: a Unix socket or a Windows named pipe.
//!
//! The first message on a connection must carry a random token that only the
//! intended client received, so knowing the address is not enough.

use std::{
    io,
    path::{Path, PathBuf},
    time::Duration,
};

use ring::rand::{SecureRandom as _, SystemRandom};
use rusthost_package::container::sums::{hex, sha256};
use rusthost_plugin::{
    framing,
    protocol::{StreamOpen, StreamOpened},
};

use crate::platform::storage::{files, private_dir::restrict_to_owner};

const OPEN_TIMEOUT: Duration = Duration::from_secs(5);
/// Socket addresses hold about 104 bytes on macOS and 108 on Linux.
#[cfg(unix)]
const MAX_SOCKET_PATH: usize = 100;

/// `count` random bytes in hexadecimal.
pub fn random_name(count: usize) -> io::Result<String> {
    let mut bytes = vec![0; count];
    SystemRandom::new()
        .fill(&mut bytes)
        .map_err(|_unspecified| io::Error::other("the system has no random numbers"))?;
    Ok(hex(&bytes))
}

#[cfg(unix)]
pub type LocalStream = tokio::net::UnixStream;
#[cfg(windows)]
pub type LocalStream = tokio::net::windows::named_pipe::NamedPipeServer;

pub struct Endpoint {
    #[cfg(unix)]
    listener: tokio::net::UnixListener,
    /// The pipe instance that the next client will use.
    #[cfg(windows)]
    next: tokio::sync::Mutex<LocalStream>,
    pub address: String,
    pub token: String,
    /// What to delete afterwards: the socket, or its temporary folder.
    leftovers: Vec<PathBuf>,
}

impl Endpoint {
    /// Listen in `folder`, which becomes private to the current account.
    #[cfg(unix)]
    pub fn bind(folder: &Path) -> io::Result<Self> {
        files::create_dir_all(folder)?;
        restrict_to_owner(folder)?;
        let mut leftovers = Vec::new();
        let mut path = folder.join(format!("{}.sock", random_name(6)?));
        if path.as_os_str().len() > MAX_SOCKET_PATH {
            // TMPDIR can itself be long. Keep all 48 random bits and check
            // the platform's actual limit before creating a private directory.
            let short = std::env::temp_dir().join(random_name(6)?);
            path = short.join("s");
            std::os::unix::net::SocketAddr::from_pathname(&path)?;
            create_private_dir(&short)?;
            leftovers.push(short);
        }
        let listener = tokio::net::UnixListener::bind(&path)?;
        leftovers.insert(0, path.clone());
        let address = path
            .into_os_string()
            .into_string()
            .map_err(|_invalid| io::Error::other("the data directory's path is not valid text"))?;
        Ok(Self {
            listener,
            address,
            token: random_name(32)?,
            leftovers,
        })
    }

    /// Listen on a pipe with a random name. `folder` is where others look for
    /// the address, so it becomes private to the current account.
    #[cfg(windows)]
    pub fn bind(folder: &Path) -> io::Result<Self> {
        use tokio::net::windows::named_pipe::ServerOptions;

        files::create_dir_all(folder)?;
        restrict_to_owner(folder)?;
        let address = format!(r"\\.\pipe\rusthost-{}", random_name(16)?);
        let next = ServerOptions::new()
            .first_pipe_instance(true)
            .reject_remote_clients(true)
            .create(&address)?;
        Ok(Self {
            next: tokio::sync::Mutex::new(next),
            address,
            token: random_name(32)?,
            leftovers: Vec::new(),
        })
    }

    /// The next connection. Cancel safe.
    #[cfg(unix)]
    pub async fn accept(&self) -> io::Result<LocalStream> {
        self.listener.accept().await.map(|(stream, _)| stream)
    }

    /// The next connection. Cancel safe.
    #[cfg(windows)]
    pub async fn accept(&self) -> io::Result<LocalStream> {
        use tokio::net::windows::named_pipe::ServerOptions;

        let mut waiting = self.next.lock().await;
        waiting.connect().await?;
        let next = ServerOptions::new()
            .reject_remote_clients(true)
            .create(&self.address)?;
        Ok(std::mem::replace(&mut *waiting, next))
    }
}

impl Drop for Endpoint {
    fn drop(&mut self) {
        for path in &self.leftovers {
            // Both are ours; a leftover is harmless and unreachable.
            let _ = std::fs::remove_file(path).or_else(|_folder| std::fs::remove_dir(path));
        }
    }
}

#[cfg(unix)]
fn create_private_dir(path: &Path) -> io::Result<()> {
    use std::os::unix::fs::DirBuilderExt as _;
    std::fs::DirBuilder::new().mode(0o700).create(path)
}

/// Whether an accept error may pass while the endpoint stays usable, such as a
/// shortage of file descriptors or a visitor that left at once.
pub fn is_passing(error: &io::Error) -> bool {
    use io::ErrorKind::{
        BrokenPipe, ConnectionAborted, ConnectionReset, Interrupted, OutOfMemory, WouldBlock,
    };
    #[cfg(unix)]
    const SHORTAGES: &[i32] = &[libc::EMFILE, libc::ENFILE, libc::ENOBUFS, libc::ENOMEM];
    /// Too many open files, no memory (two codes), all pipe instances busy, and
    /// no system resources.
    #[cfg(windows)]
    const SHORTAGES: &[i32] = &[4, 8, 14, 231, 1450];

    matches!(
        error.kind(),
        BrokenPipe | ConnectionAborted | ConnectionReset | Interrupted | OutOfMemory | WouldBlock
    ) || error
        .raw_os_error()
        .is_some_and(|code| SHORTAGES.contains(&code))
}

/// Check the first message of a connection. The caller answers with
/// [`admit`] once it can serve it.
pub async fn is_authorized(stream: &mut LocalStream, kind: &str, token: &str) -> bool {
    let opening = tokio::time::timeout(OPEN_TIMEOUT, framing::read_async::<StreamOpen>(stream));
    match opening.await {
        // Comparing digests takes the same time for every wrong token.
        Ok(Ok(Some(open))) => {
            open.open == kind && sha256(open.token.as_bytes()) == sha256(token.as_bytes())
        }
        _ => false,
    }
}

pub async fn admit(stream: &mut LocalStream) -> io::Result<()> {
    framing::write_async(stream, &StreamOpened { ok: true }).await
}
