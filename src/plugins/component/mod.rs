//! Portable providers share the broker and its grants, scheduler, deadlines
//! and publication path. Only the implementation of a single call differs.

mod files;

use std::{path::Path, sync::Arc, time::Duration};

use ring::rand::{SecureRandom as _, SystemRandom};
use rusthost_package::{
    manifest::{HostCapability, LimitKey, Operation},
    plugin::PluginPackage,
};
use tokio::time::sleep_until;
use tokio_util::sync::CancellationToken;
use wasmtime::{
    Engine, Store, StoreLimits, StoreLimitsBuilder,
    component::{Component, HasSelf, Linker},
};

use self::files::Files;
use super::{
    calls::{dispatch::cancelled, tree::CallContext},
    failure::{CallError, Result, code, invalid_package, refuse},
    installation::install::{SpawnApproval, blocking},
    jobs::files::Source,
    plugin::Plugin,
    supervision::process::{Outcome, ProgressSink},
};
use crate::platform::{
    storage::layout,
    wasm::{
        self, Ticker,
        wasi::{self, Guest as _},
    },
};

mod bindings {
    wasmtime::component::bindgen!({
        path: "wit/plugin",
        world: "plugin",
        imports: { default: trappable },
        exports: { default: async },
    });
}
use bindings::rusthost::plugin::{
    host,
    types::{self, Failure, Input},
};

const MAX_ARGS: usize = 64 * 1024;
const MAX_RESULT: usize = 512 * 1024;

fn limit() -> CallError {
    refuse(code::LIMIT_EXCEEDED, "component resource limit exceeded")
}

fn timeout() -> CallError {
    refuse(code::TIMED_OUT, "the component did not finish in time")
}

fn failure(error: Failure) -> CallError {
    match error {
        Failure::InvalidArguments => {
            refuse(code::INVALID_ARGUMENTS, "component rejected the arguments")
        }
        Failure::Unavailable => refuse(code::UNAVAILABLE, "component operation unavailable"),
        Failure::Internal => refuse(code::INTERNAL, "component operation failed"),
        Failure::LimitExceeded => limit(),
    }
}

fn trapped(error: wasmtime::Error) -> CallError {
    // Never forward guest trap text, file names or backtraces.
    error
        .downcast::<CallError>()
        .unwrap_or_else(|_trap| refuse(code::PLUGIN_CRASHED, "component trapped"))
}

struct Call {
    limits: StoreLimits,
    calls: u32,
    entropy: Option<u64>,
    files: Files,
    progress: Option<ProgressSink>,
    cancel: CancellationToken,
}

impl Call {
    fn new(plugin: &Plugin, cancel: CancellationToken) -> Self {
        Self {
            limits: StoreLimitsBuilder::new()
                .memory_size(64 * 1024 * 1024)
                .memories(1)
                .table_elements(100_000)
                .tables(8)
                .instances(100)
                .trap_on_grow_failure(true)
                .build(),
            calls: 4096,
            entropy: plugin
                .approved
                .host
                .contains(&HostCapability::SecureRandom)
                .then_some(64 * 1024),
            files: Files::default(),
            progress: None,
            cancel,
        }
    }

    fn random(&mut self, len: u64) -> wasmtime::Result<Vec<u8>> {
        self.charge()?;
        let remaining = self
            .entropy
            .as_mut()
            .ok_or_else(|| refuse(code::NOT_APPROVED, "secure-random was not approved"))?;
        *remaining = remaining.checked_sub(len).ok_or_else(limit)?;
        let mut bytes = vec![0; usize::try_from(len)?];
        SystemRandom::new()
            .fill(&mut bytes)
            .map_err(|_error| refuse(code::UNAVAILABLE, "secure randomness unavailable"))?;
        Ok(bytes)
    }
}

impl wasi::Guest for Call {
    fn charge(&mut self) -> wasmtime::Result<()> {
        self.calls = self.calls.checked_sub(1).ok_or_else(limit)?;
        Ok(())
    }

    fn output(&mut self, _bytes: &[u8]) {}
}

impl types::Host for Call {}
impl host::Host for Call {
    fn read(&mut self, handle: u64) -> wasmtime::Result<Vec<u8>> {
        self.charge()?;
        Ok(self.files.read(handle)?)
    }

    fn open_output(&mut self, slot: String, media: String) -> wasmtime::Result<u64> {
        self.charge()?;
        Ok(self.files.open(slot, media)?)
    }

    fn write(&mut self, handle: u64, bytes: Vec<u8>) -> wasmtime::Result<()> {
        self.charge()?;
        Ok(self.files.write(handle, bytes)?)
    }

    fn progress(&mut self, stage: String, fraction: Option<f64>) -> wasmtime::Result<()> {
        self.charge()?;
        if stage.len() > 128
            || stage.chars().any(char::is_control)
            || fraction.is_some_and(|f| !(0.0..=1.0).contains(&f))
        {
            return Err(refuse(code::INVALID_ARGUMENTS, "invalid job progress").into());
        }
        let report = self
            .progress
            .as_ref()
            .ok_or_else(|| refuse(code::INVALID_ARGUMENTS, "only jobs may report progress"))?;
        report(stage, fraction);
        Ok(())
    }

    fn cancelled(&mut self) -> wasmtime::Result<bool> {
        self.charge()?;
        Ok(self.cancel.is_cancelled())
    }
}

pub(super) struct Program {
    entry: bindings::PluginPre<Call>,
    ticker: Ticker,
}

impl Program {
    fn compile(bytes: &[u8], cache: Option<&Path>) -> wasmtime::Result<Self> {
        let engine = Engine::new(&wasm::config(cache)?)?;
        let component = Component::new(&engine, bytes)?;
        let mut linker = Linker::<Call>::new(&engine);
        bindings::Plugin::add_to_linker::<_, HasSelf<_>>(&mut linker, |call| call)?;
        wasi::add_to_linker(&mut linker)?;
        let mut random = linker.instance("wasi:random/random@0.2.12")?;
        random.func_wrap("get-random-bytes", |mut store, (len,): (u64,)| {
            Ok((store.data_mut().random(len)?,))
        })?;
        random.func_wrap("get-random-u64", |mut store, (): ()| {
            let bytes = store.data_mut().random(8)?;
            Ok((u64::from_le_bytes(bytes.as_slice().try_into()?),))
        })?;
        let entry = bindings::PluginPre::new(linker.instantiate_pre(&component)?)?;
        Ok(Self {
            entry,
            ticker: Ticker::start(engine)?,
        })
    }

    async fn invoke(
        &self,
        call: Call,
        request: Option<(&str, &str, &[Input])>,
    ) -> Result<(String, Files)> {
        let mut store = Store::new(self.entry.engine(), call);
        store.limiter(|call| &mut call.limits);
        store.set_epoch_deadline(1);
        store.epoch_deadline_async_yield_and_update(1);
        let _tick = self.ticker.enter();
        let instance = self
            .entry
            .instantiate_async(&mut store)
            .await
            .map_err(trapped)?;
        let operations = instance.rusthost_plugin_operations();
        let answer = if let Some((operation, args, inputs)) = request {
            operations
                .call_run(&mut store, operation, args, inputs)
                .await
                .map_err(trapped)?
                .map_err(failure)?
        } else {
            operations
                .call_check(&mut store)
                .await
                .map_err(trapped)?
                .map_err(failure)?;
            String::new()
        };
        Ok((answer, store.into_data().files))
    }
}

pub(super) fn compile(package: &PluginPackage, cache: Option<&Path>) -> Result<Program> {
    let bytes = package.component_bytes().map_err(invalid_package)?;
    Program::compile(&bytes, cache).map_err(|error| {
        refuse(
            code::INCOMPATIBLE,
            format!("cannot link plugin component: {error}"),
        )
    })
}

// Initialize on a blocking worker. Cancelling the first caller must not
// launch another compiler while its detached compilation is still running.
fn program(plugin: &Plugin, cache: &Path) -> Result<Arc<Program>> {
    plugin.generation.check_installed()?;
    plugin
        .component
        .get_or_init(|| compile(&plugin.package, Some(cache)).map(Arc::new))
        .clone()
}

impl super::engine::Engine {
    /// Run the startup probe before publishing the candidate.
    pub(super) async fn probe_component(
        &self,
        plugin: &Arc<Plugin>,
        approval: Option<Arc<SpawnApproval>>,
    ) -> Result<()> {
        let cache = layout::plugin_cache(&self.environment.data_dir).join("wasm");
        let owner = Arc::clone(plugin);
        let program = blocking(move || {
            let program = program(&owner, &cache)?;
            if let Some(approval) = approval {
                drop(approval.check()?);
            }
            Ok(program)
        })
        .await?;
        let call = Call::new(plugin, plugin.retiring.clone());
        let budget = Duration::from_millis(plugin.values().limit(LimitKey::RequestTimeout))
            .min(Duration::from_secs(5));
        tokio::time::timeout(budget, program.invoke(call, None))
            .await
            .map_err(|_elapsed| timeout())??;
        Ok(())
    }

    pub(super) async fn run_component(
        &self,
        plugin: &Arc<Plugin>,
        context: &CallContext,
        operation: &Operation,
        args: &serde_json::Value,
        sources: Vec<Source>,
        progress: ProgressSink,
    ) -> Outcome {
        let run = async {
            let args = args.to_string();
            if args.len() > MAX_ARGS {
                return Err(limit());
            }
            let cache = layout::plugin_cache(&self.environment.data_dir).join("wasm");
            let owner = Arc::clone(plugin);
            let store = self.store.clone();
            let record = self.installed(&plugin.id)?.record;
            let slots = operation.outputs.clone();
            let max_output = context
                .tree
                .output_left()
                .min(plugin.values().limit(LimitKey::MaxJobOutput));
            let (program, files, inputs) = blocking(move || {
                store.check_record(&owner.id, Some(&record))?;
                let program = program(&owner, &cache)?;
                let (files, inputs) = Files::load(sources, slots, max_output)?;
                Ok((program, files, inputs))
            })
            .await?;
            self.check_current(plugin)?;
            let mut call = Call::new(plugin, context.cancel.clone());
            call.files = files;
            if context.folder.is_some() {
                call.progress = Some(progress);
            }
            let (answer, files) = program
                .invoke(call, Some((operation.id.as_str(), &args, &inputs)))
                .await?;
            if answer.len() > MAX_RESULT {
                return Err(limit());
            }
            let value = serde_json::from_str(&answer)
                .map_err(|_error| refuse(code::INTERNAL, "component returned invalid JSON"))?;
            let outputs = if let Some(folder) = context.folder.clone() {
                blocking(move || files.stage(&folder)).await?
            } else {
                Vec::new()
            };
            Ok((value, outputs))
        };
        tokio::select! {
            biased;
            () = context.cancel.cancelled() => Err(cancelled()),
            () = plugin.stopping.cancelled() => Err(cancelled()),
            () = sleep_until(context.deadline) => Err(timeout()),
            result = run => result,
        }
    }
}
