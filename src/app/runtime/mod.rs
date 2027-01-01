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
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    thread::JoinHandle,
    time::Duration,
};

use wasmtime::{
    Cache, CacheConfig, Config, Engine, InstanceAllocationStrategy, PoolingAllocationConfig,
    component::{Component, HasSelf, InstancePre, Linker},
};

pub use bindings::rusthost::app::types::Field;
pub use call::{
    Budget, CLEAN_UP, Call, Content, Failure, GuestRequest, GuestResponse, OpenTransaction,
    RequestBody,
};

use super::limits::AppLimit;
use crate::{
    host::config::package::Effective,
    platform::storage,
    plugins::failure::{Result, code, failed, refuse},
};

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

#[derive(Default)]
struct ClockState {
    stop: AtomicBool,
    active: AtomicUsize,
}

/// Each store keeps the clock running until its call ends, including
/// cancellation, startup checks and scheduled tasks.
struct Ticking<'a>(&'a AtomicUsize);

impl Drop for Ticking<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

/// The thread that lets time pass for guests. It is not a Tokio task: busy
/// guests could keep one from running, and then nothing would stop them.
struct Ticker {
    state: Arc<ClockState>,
    thread: Option<JoinHandle<()>>,
}

impl Ticker {
    fn start(engine: Engine) -> std::io::Result<Self> {
        let state = Arc::new(ClockState::default());
        let clock = Arc::clone(&state);
        let thread = std::thread::Builder::new()
            .name("app-clock".to_owned())
            .spawn(move || {
                while !clock.stop.load(Ordering::SeqCst) {
                    if clock.active.load(Ordering::SeqCst) == 0 {
                        std::thread::park();
                        continue;
                    }
                    std::thread::park_timeout(TICK);
                    engine.increment_epoch();
                }
            })?;
        Ok(Self {
            state,
            thread: Some(thread),
        })
    }

    fn enter(&self) -> Ticking<'_> {
        // unpark leaves a token if the clock is between its check and park.
        if self.state.active.fetch_add(1, Ordering::SeqCst) == 0
            && let Some(thread) = &self.thread
        {
            thread.thread().unpark();
        }
        Ticking(&self.state.active)
    }
}

impl Drop for Ticker {
    fn drop(&mut self) {
        self.state.stop.store(true, Ordering::SeqCst);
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
    ticker: Ticker,
}

impl Program {
    /// Compile a component and check that it fits. No code of it runs.
    /// Blocking, and heavy unless the result is in the cache.
    ///
    /// # Errors
    /// Names an import that is not provided or an export that is missing.
    pub fn compile(
        module: &[u8],
        has_tasks: bool,
        cache: Option<&Path>,
        limits: Option<&Effective<AppLimit>>,
    ) -> Result<Self> {
        let unusable = |error: wasmtime::Error| {
            refuse(
                code::INCOMPATIBLE,
                format!("the handler cannot be used: {error:#}"),
            )
        };
        let start_failed = || failed("The application runtime could not start");
        let config = config(cache).map_err(start_failed())?;
        let on_demand = || {
            let engine = Engine::new(&config).map_err(start_failed())?;
            Component::new(&engine, module).map_err(unusable)
        };
        // Package checks need no pool. At activation, fall back before linking
        // or running guest code if the reservation or component does not fit.
        let pool = limits.and_then(|values| pooled(&config, values, has_tasks));
        let component = pool.map_or_else(on_demand, |pool| {
            Engine::new(&pool)
                .and_then(|engine| Component::new(&engine, module))
                .or_else(|error| {
                    log::debug!("Using on-demand application allocation: {error:#}");
                    on_demand()
                })
        })?;
        let engine = component.engine().clone();
        let mut linker = Linker::new(&engine);
        let ready = add_host(&mut linker)
            .and_then(|()| linker.instantiate_pre(&component))
            .and_then(|instance| Entry::new(instance, has_tasks))
            .map_err(unusable)?;
        Ok(Self {
            ticker: Ticker::start(engine.clone())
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

fn config(cache: Option<&Path>) -> wasmtime::Result<Config> {
    let mut config = Config::new();
    config.epoch_interruption(true);
    if let Some(cache) = cache {
        storage::files::check_dirs(cache, 3)?;
        storage::files::create_dir_all(cache)?;
        storage::private_dir::restrict_to_owner(cache)?;
        let mut settings = CacheConfig::new();
        settings.with_directory(std::path::absolute(cache)?);
        config.cache(Some(Cache::new(settings)?));
    }
    Ok(config)
}

fn pooled(config: &Config, values: &Effective<AppLimit>, has_tasks: bool) -> Option<Config> {
    const TABLES_PER_CALL: u32 = 2;
    let mut pool = PoolingAllocationConfig::new();
    let requests = values.limit(AppLimit::MaxConcurrentRequests).max(1);
    let jobs = if has_tasks {
        values.limit(AppLimit::MaxActiveJobs)
    } else {
        0
    };
    let slots = u32::try_from(requests.checked_add(jobs)?).ok()?;
    let memory = values.limit(AppLimit::HandlerMemory);
    let bytes = usize::try_from(memory).ok()?;
    // Large operator limits must not force an unbounded up-front allocation.
    if slots > pool.get_total_stacks() || bytes > pool.get_max_memory_size() {
        return None;
    }

    // Reserve for every admitted call, including tasks. A typical WASI
    // component has one memory and tables for the guest and its adapter.
    let parts = u32::try_from(call::MAX_PARTS).ok()?;
    pool.total_component_instances(slots)
        .total_stacks(slots)
        .max_core_instances_per_component(parts)
        .total_core_instances(slots.checked_mul(parts)?)
        .max_memories_per_component(1)
        .total_memories(slots)
        .max_memory_size(bytes)
        .max_tables_per_component(TABLES_PER_CALL)
        .total_tables(slots.checked_mul(TABLES_PER_CALL)?)
        .table_elements(call::MAX_TABLE_ELEMENTS);
    let mut config = config.clone();
    config
        .memory_reservation(memory)
        .allocation_strategy(InstanceAllocationStrategy::Pooling(pool));
    Some(config)
}

fn add_host(linker: &mut Linker<Call>) -> wasmtime::Result<()> {
    bindings::App::add_to_linker::<_, HasSelf<_>>(linker, |call| call)?;
    wasi::add_to_linker(linker)
}
