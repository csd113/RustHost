//! Runs the component of an application with Wasmtime.
//!
//! Created only for an application with a handler. A static site never starts
//! an engine or its clock thread.

mod call;
mod host;
mod wasi;

use std::{
    path::Path,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    thread::JoinHandle,
    time::Duration,
};

use wasmtime::{
    Cache, CacheConfig, Config, Engine,
    component::{Component, HasSelf, InstancePre, Linker},
};

pub use bindings::rusthost::app::types::Field;
pub use call::{
    Budget, CLEAN_UP, Call, Content, Failure, GuestRequest, GuestResponse, OpenTransaction,
    RequestBody,
};

use crate::plugins::failure::{Result, code, failed, refuse};

/// The typed host interface, generated from the WIT files.
mod bindings {
    wasmtime::component::bindgen!({
        path: "wit",
        world: "app",
        imports: { default: async },
        exports: { default: async },
        with: {
            "rusthost:app/http.body": super::RequestBody,
            "rusthost:app/database.transaction": super::OpenTransaction,
        },
    });

    /// The same with the entry point for tasks.
    pub mod tasks {
        wasmtime::component::bindgen!({
            path: "wit",
            world: "app-with-tasks",
            imports: { default: async },
            exports: { default: async },
            with: {
                "rusthost:app/types": super::rusthost::app::types,
                "rusthost:app/http": super::rusthost::app::http,
                "rusthost:app/database": super::rusthost::app::database,
                "rusthost:app/files": super::rusthost::app::files,
                "rusthost:app/jobs": super::rusthost::app::jobs,
                "rusthost:app/sessions": super::rusthost::app::sessions,
                "rusthost:app/assets": super::rusthost::app::assets,
                "rusthost:app/settings": super::rusthost::app::settings,
                "rusthost:app/log": super::rusthost::app::log,
            },
        });
    }
}

/// How often running guests are looked at. Provisional.
const TICK: Duration = Duration::from_millis(10);

/// The thread that lets time pass for guests. It is not a Tokio task: busy
/// guests could keep one from running, and then nothing would stop them.
struct Ticker {
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}

impl Ticker {
    fn start(engine: Engine) -> std::io::Result<Self> {
        let stop = Arc::new(AtomicBool::new(false));
        let stopped = Arc::clone(&stop);
        let thread = std::thread::Builder::new()
            .name("app-clock".to_owned())
            .spawn(move || {
                while !stopped.load(Ordering::SeqCst) {
                    std::thread::park_timeout(TICK);
                    engine.increment_epoch();
                }
            })?;
        Ok(Self {
            stop,
            thread: Some(thread),
        })
    }
}

impl Drop for Ticker {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(thread) = self.thread.take() {
            thread.thread().unpark();
            if thread.join().is_err() {
                log::error!("The clock of the application failed");
            }
        }
    }
}

enum Entry {
    Requests(bindings::AppPre<Call>),
    RequestsAndTasks(bindings::tasks::AppWithTasksPre<Call>),
}

/// A compiled application, ready to run.
pub struct Program {
    engine: Engine,
    entry: Entry,
    _ticker: Ticker,
}

impl Program {
    /// Compile a component and check that it fits. No code of it runs.
    /// Blocking, and heavy unless the result is in the cache.
    ///
    /// # Errors
    /// Names an import that is not provided or an export that is missing.
    pub fn compile(module: &[u8], has_tasks: bool, cache: Option<&Path>) -> Result<Self> {
        let unusable = |error: wasmtime::Error| {
            refuse(
                code::INCOMPATIBLE,
                format!("the handler cannot be used: {error:#}"),
            )
        };
        let engine = engine(cache).map_err(failed("The application runtime could not start"))?;
        let component = Component::new(&engine, module).map_err(unusable)?;
        let mut linker = Linker::new(&engine);
        let ready = add_host(&mut linker)
            .and_then(|()| linker.instantiate_pre(&component))
            .and_then(|instance| Entry::new(instance, has_tasks))
            .map_err(unusable)?;
        Ok(Self {
            _ticker: Ticker::start(engine.clone())
                .map_err(failed("The clock of the application could not start"))?,
            engine,
            entry: ready,
        })
    }
}

impl Entry {
    fn new(instance: InstancePre<Call>, has_tasks: bool) -> wasmtime::Result<Self> {
        if has_tasks {
            bindings::tasks::AppWithTasksPre::new(instance).map(Self::RequestsAndTasks)
        } else {
            bindings::AppPre::new(instance).map(Self::Requests)
        }
    }
}

fn engine(cache: Option<&Path>) -> wasmtime::Result<Engine> {
    let mut config = Config::new();
    config.epoch_interruption(true);
    if let Some(cache) = cache {
        crate::storage::files::check_dirs(cache, 3)?;
        crate::storage::files::create_dir_all(cache)?;
        crate::storage::private_dir::restrict_to_owner(cache)?;
        let mut settings = CacheConfig::new();
        settings.with_directory(std::path::absolute(cache)?);
        config.cache(Some(Cache::new(settings)?));
    }
    Engine::new(&config)
}

fn add_host(linker: &mut Linker<Call>) -> wasmtime::Result<()> {
    bindings::App::add_to_linker::<_, HasSelf<_>>(linker, |call| call)?;
    wasi::add_to_linker(linker)
}
