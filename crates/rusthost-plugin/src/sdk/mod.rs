//! The plugin side of the protocol: one reader, and a thread for each call.

pub mod call;
pub mod nested;
pub mod service;
mod session;

use std::{
    collections::BTreeMap,
    io,
    sync::{Arc, mpsc},
    time::Duration,
};

use rusthost_package::{
    Problems,
    manifest::{Lifecycle, OperationKind, PluginManifest},
};
use serde::{Serialize, de::DeserializeOwned};
use serde_json::Value;

use crate::{
    framing,
    protocol::{
        BackupHello, CallError, Hello, HostCall, HostMessage, Identity, PROTOCOL, PluginMessage,
        Ready, Reply, code,
    },
};
use call::Call;
use service::Service;
use session::Session;

/// How long running calls may clean up after the host has gone away.
const ORPHAN_GRACE: Duration = Duration::from_secs(3);

/// Why a plugin could not run.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("the plugin manifest is not valid:\n{0}")]
    Manifest(#[from] Problems),
    #[error("{0}")]
    Setup(String),
    #[error("the connection to RustHost failed: {0}")]
    Io(#[from] io::Error),
    #[error("the service stopped: {0}")]
    Service(CallError),
}

pub type Result<T, E = Error> = std::result::Result<T, E>;

type Outcome = std::result::Result<Value, CallError>;
type Handler = Box<dyn Fn(&Call, Value) -> Outcome + Send + Sync>;
type ServiceMain = Box<dyn FnOnce(&Service) -> std::result::Result<(), CallError> + Send>;

/// A plugin: its manifest and a handler for every operation.
///
/// Standard output belongs to the protocol. Write diagnostics to standard
/// error, which `RustHost` keeps as the plugin's log.
pub struct Plugin {
    manifest: PluginManifest,
    handlers: BTreeMap<String, Handler>,
    service: Option<(String, ServiceMain)>,
    setup_error: Option<String>,
}

impl Plugin {
    /// Start from the text of `plugin.toml`, usually
    /// `include_str!("../plugin.toml")`.
    ///
    /// # Errors
    /// Lists every problem in the manifest.
    pub fn from_manifest(text: &str) -> Result<Self> {
        let manifest = PluginManifest::parse_source(text)?;
        if !matches!(
            manifest.entry,
            rusthost_package::manifest::EntryPoint::Native(_)
        ) {
            return Err(Error::Setup(
                "the native SDK requires a [process] entry".to_owned(),
            ));
        }
        Ok(Self {
            manifest,
            handlers: BTreeMap::new(),
            service: None,
            setup_error: None,
        })
    }

    /// Answer an operation of kind `request`.
    #[must_use]
    pub fn request<A, R>(
        self,
        operation: &str,
        handler: impl Fn(&Call, A) -> std::result::Result<R, CallError> + Send + Sync + 'static,
    ) -> Self
    where
        A: DeserializeOwned,
        R: Serialize,
    {
        self.handle(operation, OperationKind::Request, handler)
    }

    /// Run an operation of kind `job`.
    #[must_use]
    pub fn job<A, R>(
        self,
        operation: &str,
        handler: impl Fn(&Call, A) -> std::result::Result<R, CallError> + Send + Sync + 'static,
    ) -> Self
    where
        A: DeserializeOwned,
        R: Serialize,
    {
        self.handle(operation, OperationKind::Job, handler)
    }

    fn handle<A, R>(
        mut self,
        operation: &str,
        kind: OperationKind,
        handler: impl Fn(&Call, A) -> std::result::Result<R, CallError> + Send + Sync + 'static,
    ) -> Self
    where
        A: DeserializeOwned,
        R: Serialize,
    {
        if !self.register(operation, kind) {
            return self;
        }
        let handler = move |call: &Call, args: Value| {
            let args = serde_json::from_value(args)
                .map_err(|error| CallError::new(code::INVALID_ARGUMENTS, error.to_string()))?;
            serde_json::to_value(handler(call, args)?)
                .map_err(|error| CallError::new(code::INTERNAL, error.to_string()))
        };
        self.handlers
            .insert(operation.to_owned(), Box::new(handler));
        self
    }

    /// Run the continuous work of a persistent plugin. `main` runs in its own
    /// thread and returns once [`Service::is_stopping`] is true.
    #[must_use]
    pub fn service(
        mut self,
        operation: &str,
        main: impl FnOnce(&Service) -> std::result::Result<(), CallError> + Send + 'static,
    ) -> Self {
        if self.register(operation, OperationKind::Service) {
            self.service = Some((operation.to_owned(), Box::new(main)));
        }
        self
    }

    fn register(&mut self, id: &str, kind: OperationKind) -> bool {
        if self.setup_error.is_some() {
            return false;
        }
        if self.manifest.operation(id).is_none_or(|op| op.kind != kind) {
            self.setup_error = Some(format!("{id} is not declared as a {kind:?}"));
        } else if self.handlers.contains_key(id)
            || (kind == OperationKind::Service && self.service.is_some())
        {
            self.setup_error = Some(format!(
                "duplicate handler or service registration for {id}"
            ));
        }
        self.setup_error.is_none()
    }

    /// Serve the host until it says stop or closes the connection.
    ///
    /// # Errors
    /// Fails if a handler is missing, the host is incompatible, or the
    /// connection breaks.
    pub fn run(self) -> Result<()> {
        self.check_handlers()?;
        let message = framing::read(&mut io::stdin().lock())?;
        self.serve(message, None)
    }

    /// Opt in to the operator-only Backup contract. A package probe has no
    /// context. A handler must obtain it with [`Call::backup`] before use.
    ///
    /// # Errors
    /// As for [`Self::run`], or if another Backup worker owns the instance.
    pub fn run_backup(self) -> Result<()> {
        self.check_handlers()?;
        let greeting = framing::read::<BackupHello>(&mut io::stdin().lock())?
            .ok_or_else(|| Error::Setup("missing greeting".to_owned()))?;
        self.serve(Some(greeting.message), greeting.backup)
    }

    fn serve(
        self,
        message: Option<HostMessage>,
        backup: Option<crate::protocol::BackupContext>,
    ) -> Result<()> {
        let Some(HostMessage::Hello(hello)) = message else {
            return Err(Error::Setup(
                "this program is a RustHost plugin and is started by RustHost".to_owned(),
            ));
        };
        self.check_host(&hello)?;
        let backup = backup
            .map(|context| {
                let file = std::fs::OpenOptions::new()
                    .write(true)
                    .open(context.worker_lock())?;
                file.try_lock().map_err(io::Error::other)?;
                Ok::<_, io::Error>((context, file))
            })
            .transpose()?;
        let identity = hello.plugin.clone();
        let mut session = Session::new(hello);
        session.backup = backup;
        let session = Arc::new(session);
        let message = PluginMessage::Ready(Ready {
            protocol: PROTOCOL,
            plugin: identity,
        });
        if session.backup.is_some() {
            use std::io::Write as _;
            let frame = framing::encode(&crate::protocol::BackupReady {
                message,
                backup_locked: true,
            })?;
            let mut out = io::stdout().lock();
            out.write_all(&frame)?;
            out.flush()?;
        } else {
            session.send(&message)?;
        }
        // Both threads report here, and returning ends the process. A thread that
        // waits for the host cannot be woken in any other way.
        let (ended, ends) = mpsc::channel();
        if let Some((_, main)) = self.service {
            session.begin_service();
            let (service, ended) = (Service::new(Arc::clone(&session)), ended.clone());
            std::thread::spawn(move || {
                if let Some(error) = service.run(main) {
                    // Nobody listens once the plugin is stopping.
                    let _ = ended.send(Err(Error::Service(error)));
                }
            });
        }
        let (reader, handlers) = (Arc::clone(&session), Arc::new(self.handlers));
        std::thread::spawn(move || {
            let _ = ended.send(read_messages(&reader, &handlers).map_err(Error::from));
        });
        let result = ends
            .recv()
            .unwrap_or_else(|_closed| Err(io::Error::from(io::ErrorKind::BrokenPipe).into()));
        session.stop(result.as_ref().copied().unwrap_or(ORPHAN_GRACE));
        result.map(|_| ())
    }

    /// Every operation in the manifest needs a handler, and the other way round.
    fn check_handlers(&self) -> Result<()> {
        if let Some(error) = &self.setup_error {
            return Err(Error::Setup(error.clone()));
        }
        for operation in &self.manifest.operations {
            let id = operation.id.as_str();
            let handled = match operation.kind {
                OperationKind::Request | OperationKind::Job => self.handlers.contains_key(id),
                OperationKind::Service => self.service.as_ref().is_some_and(|(name, _)| name == id),
            };
            if !handled {
                return Err(Error::Setup(format!(
                    "{id} is in the manifest but has no handler"
                )));
            }
        }
        if self.service.is_some() && self.manifest.entry.lifecycle() != Lifecycle::Persistent {
            return Err(Error::Setup(
                "a service needs lifecycle = \"persistent\"".to_owned(),
            ));
        }
        Ok(())
    }

    /// Without a common protocol the plugin exits and sends nothing.
    fn check_host(&self, hello: &Hello) -> Result<()> {
        if !hello.protocols.contains(&PROTOCOL) || !self.manifest.protocol.contains(&PROTOCOL) {
            return Err(Error::Setup(
                "this RustHost speaks another plugin protocol".to_owned(),
            ));
        }
        let own = Identity {
            id: self.manifest.id.to_string(),
            version: self.manifest.version.clone(),
        };
        if hello.plugin != own {
            return Err(Error::Setup(format!(
                "this program is {} {}, not {} {}",
                own.id, own.version, hello.plugin.id, hello.plugin.version
            )));
        }
        Ok(())
    }
}

/// Read until the host says stop or goes away, and return how long running
/// work may take to finish. Nothing else reads, so work never delays a cancel.
fn read_messages(
    session: &Arc<Session>,
    handlers: &Arc<BTreeMap<String, Handler>>,
) -> io::Result<Duration> {
    let mut input = io::stdin().lock();
    while let Some(message) = framing::read(&mut input)? {
        match message {
            HostMessage::Call(call) => start_call(session, handlers, call)?,
            HostMessage::Shutdown(shutdown) => {
                return Ok(Duration::from_millis(shutdown.timeout_ms));
            }
            message => session.receive(message)?,
        }
    }
    Ok(ORPHAN_GRACE)
}

fn start_call(
    session: &Arc<Session>,
    handlers: &Arc<BTreeMap<String, Handler>>,
    mut request: HostCall,
) -> io::Result<()> {
    let id = request.id;
    let operation = std::mem::take(&mut request.operation);
    let args = request.args.take();
    let (session, handlers) = (Arc::clone(session), Arc::clone(handlers));
    // Register and snapshot before the reader can apply another settings
    // message or cancellation, even if the worker thread starts later.
    let guard = session.begin_call(id)?;
    let call = Call::new(Arc::clone(&session), request, guard.cancelled());
    std::thread::spawn(move || {
        let outcome = handlers.get(&operation).map_or_else(
            || {
                Err(CallError::new(
                    code::UNKNOWN_OPERATION,
                    format!("{operation} is not known"),
                ))
            },
            |handler| run_handler(handler, call, args),
        );
        if session
            .send(&PluginMessage::Reply(Reply::new(id, outcome)))
            .is_err()
        {
            // The host is gone. The reader notices and ends the process.
            let _ = io::Write::write_all(&mut io::stderr(), b"RustHost closed the connection\n");
        }
        drop(guard);
    });
    Ok(())
}

fn run_handler(
    handler: &Handler,
    call: Call,
    args: Value,
) -> std::result::Result<(Value, Vec<crate::protocol::FileRef>), CallError> {
    let work = std::panic::AssertUnwindSafe(|| handler(&call, args));
    let result = std::panic::catch_unwind(work).unwrap_or_else(|_panic| {
        Err(CallError::new(
            code::INTERNAL,
            "the plugin failed unexpectedly",
        ))
    })?;
    Ok((result, call.into_outputs()))
}
