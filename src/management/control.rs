//! The owner-only control socket of a running instance.
//!
//! The first frame opens the connection with a token, the second is a
//! [`Request`]. The instance answers with phases and one final event.
//! Closing the connection cancels a running call.

use std::{io, path::Path, sync::Arc, time::Duration};

use rusthost_plugin::framing;
use serde::{Deserialize, Serialize};
use tokio::{
    io::{AsyncReadExt as _, split},
    sync::mpsc,
    task::JoinSet,
    time::timeout,
};
use tokio_util::sync::CancellationToken;

use super::{Event, Management, Phase, Request};
use crate::{
    platform::storage::{files, layout},
    plugins::{
        ProgressSink,
        endpoint::{Endpoint, LocalStream, admit, is_authorized},
        failure::{code, refuse},
    },
};

pub const KIND: &str = "control";
/// Tells other processes of the same account where to connect.
const ACCESS_FILE: &str = "access.json";
const MAX_ACCESS_BYTES: u64 = 4096;
const REQUEST_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_CONNECTIONS: usize = 32;

#[derive(Serialize, Deserialize)]
pub struct Access {
    pub address: String,
    pub token: String,
}

pub fn read_access(data_dir: &Path) -> io::Result<Access> {
    let folder = layout::control(data_dir);
    files::check_dirs(&folder, 2)?;
    let path = folder.join(ACCESS_FILE);
    let bytes = files::read_bounded(&path, MAX_ACCESS_BYTES)?;
    serde_json::from_slice(&bytes).map_err(io::Error::from)
}

/// Remove the way in, once nothing serves it any more.
pub fn close(data_dir: &Path) -> io::Result<()> {
    let folder = layout::control(data_dir);
    files::check_dirs(&folder, 2)?;
    crate::plugins::remove_dir(&folder)
}

fn open(data_dir: &Path) -> io::Result<Endpoint> {
    let folder = layout::control(data_dir);
    // Sockets of an instance that crashed. This one holds the instance lock.
    close(data_dir)?;
    let endpoint = Endpoint::bind(&folder)?;
    let access = Access {
        address: endpoint.address.clone(),
        token: endpoint.token.clone(),
    };
    files::Directory::open(&folder)?.write(ACCESS_FILE, &serde_json::to_vec(&access)?)?;
    Ok(endpoint)
}

/// Accept requests until the task is aborted.
pub async fn serve(data_dir: std::path::PathBuf, management: Management) {
    let endpoint = match open(&data_dir) {
        Ok(endpoint) => endpoint,
        Err(error) => {
            log::error!("The control socket is not available: {error}");
            return;
        }
    };
    let mut connections = JoinSet::new();
    loop {
        tokio::select! {
            Some(_) = connections.join_next() => {}
            accepted = endpoint.accept(), if connections.len() < MAX_CONNECTIONS => match accepted {
                Ok(stream) => {
                    let token = endpoint.token.clone();
                    connections.spawn(answer(stream, token, management.clone()));
                }
                Err(error) => {
                    log::warn!("The control socket failed to accept: {error}");
                    tokio::time::sleep(Duration::from_secs(1)).await;
                }
            }
        }
    }
}

async fn answer(mut stream: LocalStream, token: String, management: Management) {
    if !is_authorized(&mut stream, KIND, &token).await || admit(&mut stream).await.is_err() {
        return;
    }
    let request = timeout(REQUEST_TIMEOUT, framing::read_async::<Request>(&mut stream)).await;
    let (mut reader, mut writer) = split(stream);
    let request = match request {
        Ok(Ok(Some(request))) => request,
        Ok(Err(error)) => {
            let refused = refuse(
                code::INVALID_ARGUMENTS,
                format!("this RustHost does not understand the request: {error}"),
            );
            // The client may be gone already.
            drop(framing::write_async(&mut writer, &Event::Failed(refused)).await);
            return;
        }
        _ => return,
    };
    let (sender, mut events) = mpsc::channel(64);
    let phases = sender.clone();
    let progress: ProgressSink = Arc::new(move |text, fraction| {
        // Only the latest phase matters, so a slow client may miss some.
        drop(phases.try_send(Event::Phase(Phase { text, fraction })));
    });
    let cancel = CancellationToken::new();
    let gone = cancel.clone();
    let work = async move {
        let event = match management.handle(request, progress, cancel).await {
            Ok(response) => Event::Finished(Box::new(response)),
            Err(error) => Event::Failed(error),
        };
        drop(sender.send(event).await);
    };
    let relay = async {
        while let Some(event) = events.recv().await {
            let last = !matches!(event, Event::Phase(_));
            if let Err(error) = framing::write_async(&mut writer, &event).await {
                if last && error.kind() == io::ErrorKind::InvalidData {
                    let refused = refuse(code::INTERNAL, "the answer is too large to send");
                    drop(framing::write_async(&mut writer, &Event::Failed(refused)).await);
                }
                return;
            }
            if last {
                return;
            }
        }
    };
    let left = async {
        // A cancellation byte or a disconnect requests cancellation. The
        // client may still be waiting for the actual outcome of a change.
        let mut byte = [0];
        drop(reader.read(&mut byte).await);
        gone.cancel();
        std::future::pending::<()>().await;
    };
    tokio::select! {
        ((), ()) = async { tokio::join!(work, relay) } => {}
        () = left => {}
    }
}
