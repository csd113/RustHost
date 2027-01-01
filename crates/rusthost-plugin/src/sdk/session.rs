//! State shared by the reader, the calls and the service of one process.

use std::{
    collections::{BTreeMap, HashMap},
    io::{self, Write as _},
    path::{Path, PathBuf},
    sync::{
        Arc, Condvar, Mutex, MutexGuard, PoisonError,
        atomic::{AtomicBool, Ordering},
        mpsc,
    },
    time::Duration,
};

use serde_json::Value;

#[cfg(feature = "streams")]
use crate::protocol::StreamAccess;
use crate::{
    framing,
    protocol::{
        CallError, Hello, HostMessage, PluginCall, PluginMessage, Progress, Reply, Settings, code,
    },
};

/// What the host reports about a nested call.
pub enum NestedEvent {
    Progress,
    Reply(Reply),
}

struct Waiting {
    events: mpsc::SyncSender<NestedEvent>,
    progress: Option<Progress>,
}

#[derive(Default)]
struct Active {
    calls: HashMap<u64, Arc<AtomicBool>>,
    last_call: Option<u64>,
    /// The service counts as one more piece of work.
    service: bool,
    stopping: bool,
}

pub(super) type Backup = (crate::protocol::BackupContext, std::fs::File);

pub struct Session {
    pub(super) backup: Option<Backup>,
    state_dir: PathBuf,
    /// Writes whole messages, one at a time.
    output: Mutex<io::Stdout>,
    values: Mutex<Arc<Settings>>,
    secrets: BTreeMap<String, String>,
    #[cfg(feature = "streams")]
    pub streams: Option<StreamAccess>,
    active: Mutex<Active>,
    changed: Condvar,
    next_call: Mutex<u64>,
    nested: Mutex<HashMap<u64, Waiting>>,
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

impl Settings {
    pub(super) fn worker_threads(&self) -> u64 {
        self.limits
            .get("worker_threads")
            .and_then(Value::as_u64)
            .unwrap_or(1)
    }
}

impl Session {
    pub fn new(hello: Hello) -> Self {
        Self {
            backup: None,
            state_dir: PathBuf::from(hello.state_dir),
            output: Mutex::new(io::stdout()),
            values: Mutex::new(Arc::new(Settings {
                settings: hello.settings,
                limits: hello.limits,
            })),
            secrets: hello.secrets,
            #[cfg(feature = "streams")]
            streams: hello.streams,
            active: Mutex::default(),
            changed: Condvar::new(),
            next_call: Mutex::new(1),
            nested: Mutex::default(),
        }
    }

    pub fn send(&self, message: &PluginMessage) -> io::Result<()> {
        // Once a write starts we must never send a second reply. If encoding
        // alone failed, the host is still waiting for the call to finish.
        let frame = match (framing::encode(message), message) {
            (Err(_too_large), PluginMessage::Reply(reply)) => {
                let error = CallError::new(code::LIMIT_EXCEEDED, "the result is larger than 1 MiB");
                framing::encode(&PluginMessage::Reply(Reply::new(reply.call, Err(error))))?
            }
            (encoded, _) => encoded?,
        };
        self.write_frame(&frame)
    }

    fn write_frame(&self, frame: &[u8]) -> io::Result<()> {
        let mut output = lock(&self.output);
        output.write_all(frame)?;
        output.flush()
    }

    /// Handle everything except calls and shutdown.
    pub fn receive(&self, message: HostMessage) -> io::Result<()> {
        match message {
            HostMessage::Cancel(cancel) => {
                let cancelled = lock(&self.active).calls.get(&cancel.call).cloned();
                if let Some(cancelled) = cancelled {
                    cancelled.store(true, Ordering::SeqCst);
                }
                self.changed.notify_all();
            }
            HostMessage::Settings(settings) => *lock(&self.values) = Arc::new(settings),
            HostMessage::Ping(ping) => return self.send(&PluginMessage::Pong(ping)),
            HostMessage::Progress(progress) => {
                let mut calls = lock(&self.nested);
                let waiting = calls
                    .get_mut(&progress.call)
                    .ok_or(io::ErrorKind::InvalidData)?;
                if waiting.progress.replace(progress).is_none() {
                    let _ = waiting.events.try_send(NestedEvent::Progress);
                }
                drop(calls);
            }
            HostMessage::Reply(reply) => {
                let waiting = lock(&self.nested)
                    .remove(&reply.call)
                    .ok_or(io::ErrorKind::InvalidData)?;
                // One slot is reserved for the reply. Cancellation can close
                // the receiver before the terminal message arrives.
                let _ = waiting.events.try_send(NestedEvent::Reply(reply));
            }
            HostMessage::Hello(_) | HostMessage::Call(_) | HostMessage::Shutdown(_) => {
                return Err(io::ErrorKind::InvalidData.into());
            }
        }
        Ok(())
    }

    pub fn state_dir(&self) -> &Path {
        &self.state_dir
    }

    pub fn values(&self) -> Arc<Settings> {
        Arc::clone(&lock(&self.values))
    }

    pub fn secret(&self, name: &str) -> Option<&str> {
        self.secrets.get(name).map(String::as_str)
    }

    pub fn begin_call(self: &Arc<Self>, id: u64) -> io::Result<ActiveCall> {
        let cancelled = Arc::new(AtomicBool::new(false));
        let mut active = lock(&self.active);
        if active.stopping {
            return Err(io::ErrorKind::BrokenPipe.into());
        }
        if active.last_call.is_some_and(|last| id <= last) {
            return Err(io::ErrorKind::InvalidData.into());
        }
        active.last_call = Some(id);
        active.calls.insert(id, Arc::clone(&cancelled));
        drop(active);
        Ok(ActiveCall {
            session: Arc::clone(self),
            id,
            cancelled,
        })
    }

    /// Allocate and send under one lock so concurrent calls stay in wire order.
    pub fn begin_nested(
        &self,
        mut call: PluginCall,
    ) -> Result<(u64, mpsc::Receiver<NestedEvent>), CallError> {
        let mut next = lock(&self.next_call);
        let id = *next;
        call.id = id;
        // Validate the complete frame before registering a waiter. No
        // transport failure has occurred if the call cannot be encoded.
        let frame = framing::encode(&PluginMessage::Call(call)).map_err(|_too_large| {
            CallError::new(code::LIMIT_EXCEEDED, "the nested call is larger than 1 MiB")
        })?;
        *next = id
            .checked_add(1)
            .ok_or_else(|| CallError::new(code::LIMIT_EXCEEDED, "nested call IDs exhausted"))?;
        let unavailable = |_error: io::Error| CallError::new(code::UNAVAILABLE, "RustHost is gone");
        let received = self.register_nested(id).map_err(unavailable)?;
        let result = self.write_frame(&frame);
        drop(next);
        if let Err(error) = result {
            lock(&self.nested).remove(&id);
            return Err(unavailable(error));
        }
        Ok((id, received))
    }

    fn register_nested(&self, id: u64) -> io::Result<mpsc::Receiver<NestedEvent>> {
        let (events, received) = mpsc::sync_channel(2);
        let active = lock(&self.active);
        if active.stopping {
            return Err(io::ErrorKind::BrokenPipe.into());
        }
        lock(&self.nested).insert(
            id,
            Waiting {
                events,
                progress: None,
            },
        );
        drop(active);
        Ok(received)
    }

    pub fn take_progress(&self, id: u64) -> Option<Progress> {
        lock(&self.nested).get_mut(&id)?.progress.take()
    }

    pub fn begin_service(&self) {
        lock(&self.active).service = true;
    }

    pub fn end_service(&self) {
        lock(&self.active).service = false;
        self.changed.notify_all();
    }

    pub fn is_stopping(&self) -> bool {
        lock(&self.active).stopping
    }

    /// Wait until the plugin has to stop, at most for `timeout`.
    pub fn wait_stopping(&self, timeout: Duration) -> bool {
        self.changed
            .wait_timeout_while(lock(&self.active), timeout, |active| !active.stopping)
            .unwrap_or_else(PoisonError::into_inner)
            .0
            .stopping
    }

    /// Cancel everything and wait for it to finish, at most for `timeout`.
    pub fn stop(&self, timeout: Duration) {
        let mut active = lock(&self.active);
        active.stopping = true;
        lock(&self.nested).clear();
        for cancelled in active.calls.values() {
            cancelled.store(true, Ordering::SeqCst);
        }
        self.changed.notify_all();
        drop(self.changed.wait_timeout_while(active, timeout, |active| {
            active.service || !active.calls.is_empty()
        }));
    }
}

/// Keeps a call registered until its reply has been sent.
pub struct ActiveCall {
    session: Arc<Session>,
    id: u64,
    cancelled: Arc<AtomicBool>,
}

impl ActiveCall {
    pub fn cancelled(&self) -> Arc<AtomicBool> {
        Arc::clone(&self.cancelled)
    }
}

impl Drop for ActiveCall {
    fn drop(&mut self) {
        lock(&self.session.active).calls.remove(&self.id);
        self.session.changed.notify_all();
    }
}

#[cfg(test)]
#[path = "../tests/unit/sdk.rs"]
mod tests;
