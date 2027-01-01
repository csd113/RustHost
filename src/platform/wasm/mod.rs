//! Wasmtime infrastructure shared by application and plugin components.

pub mod wasi;

use super::storage;
use std::{
    path::Path,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    thread::JoinHandle,
    time::Duration,
};
use wasmtime::{Cache, CacheConfig, Config, Engine};

/// How often running guests are looked at. Provisional.
const TICK: Duration = Duration::from_millis(10);

#[derive(Default)]
struct ClockState {
    stop: AtomicBool,
    active: AtomicUsize,
}

/// Each store keeps the clock running until its call ends, including
/// cancellation, startup checks and scheduled tasks.
pub struct Ticking<'a>(&'a AtomicUsize);

impl Drop for Ticking<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

/// The thread that lets time pass for guests. It is not a Tokio task: busy
/// guests could keep one from running, and then nothing would stop them.
pub struct Ticker {
    state: Arc<ClockState>,
    thread: Option<JoinHandle<()>>,
}

impl Ticker {
    pub fn start(engine: Engine) -> std::io::Result<Self> {
        let state = Arc::new(ClockState::default());
        let clock = Arc::clone(&state);
        let thread = std::thread::Builder::new()
            .name("wasm-clock".to_owned())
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

    pub fn enter(&self) -> Ticking<'_> {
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
                log::error!("The WebAssembly clock failed");
            }
        }
    }
}

pub fn config(cache: Option<&Path>) -> wasmtime::Result<Config> {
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
