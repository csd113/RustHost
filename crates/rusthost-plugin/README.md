# rusthost-plugin

The plugin protocol of RustHost, and the SDK for writing plugins in Rust.

For a portable `wasm32-wasip2` provider, use the [component author guide](../../docs/rhp-agent-guide.md) and the `rusthost_plugin::component` bindings. The examples below cover native plugins.

A native plugin is an ordinary program. RustHost starts it, sends it calls over standard input and reads its answers from standard output. It is not sandboxed: it can do whatever the account that runs RustHost can do, and operators are told so before they install it.

The [platform specification](https://github.com/csd113/RustHost/blob/rusthost-engine-alpha-1/docs/architecture/application-and-plugin-platform.md) is the contract: section 8 for the manifest, section 9 for the protocol.

## A complete plugin

Depend on a pinned revision. The crates are not on crates.io.

```toml
[dependencies]
rusthost-plugin = { git = "https://github.com/csd113/RustHost", rev = "<commit>" }
serde = { version = "1", features = ["derive"] }
```

`plugin.toml` is the complete list of what the plugin offers. An operation ID starts with the plugin's own ID.

```toml
format = 1
id = "thing"
name = "Thing"
version = "0.1.0"
description = "Counts bops"
license = "MIT"

[compatibility]
protocol = [1]

[process]
executable = "bin/thing"

[[operations]]
id = "thing.bops"
summary = "Count bops"
permission = "Count bops for the operator"
since = "0.1.0"
kind = "request"
callers = ["operator", "plugin"]
params = "schemas/bops.params.json"
result = "schemas/bops.result.json"
```

`schemas/bops.params.json`:

```json
{
  "type": "object",
  "additionalProperties": false,
  "required": ["times"],
  "properties": { "times": { "type": "integer", "minimum": 0 } }
}
```

`schemas/bops.result.json`:

```json
{
  "type": "object",
  "additionalProperties": false,
  "required": ["bops"],
  "properties": { "bops": { "type": "integer" } }
}
```

`src/main.rs`:

```rust,no_run
use rusthost_plugin::{Call, Plugin, protocol::CallError};
use serde::{Deserialize, Serialize};

#[derive(Deserialize)]
struct Params {
    times: u64,
}

#[derive(Serialize)]
struct Answer {
    bops: u64,
}

fn bops(_call: &Call, params: Params) -> Result<Answer, CallError> {
    Ok(Answer { bops: params.times })
}

fn main() -> rusthost_plugin::Result<()> {
    // RustHost runs bin/thing with the private state directory as its working directory.
    let executable = std::env::current_exe()?;
    let package = executable.parent().and_then(std::path::Path::parent)
        .ok_or_else(|| std::io::Error::other("missing plugin package directory"))?;
    let manifest = std::fs::read_to_string(package.join("plugin.toml"))?;
    Plugin::from_manifest(&manifest)?
        .request("thing.bops", bops)
        .run()
}
```

Add a `README.md` and a `LICENSE`, then build, package and try it. [`rusthost-pack`](../rusthost-package/README.md) comes from the same repository.

```sh
cargo build --release
rusthost-pack plugin --manifest plugin.toml --binary target/release/thing \
    --target aarch64-apple-darwin --out dist
rusthost-engine plugin install dist/thing-0.1.0-aarch64-apple-darwin.rhp
rusthost-engine plugin call thing.bops --args '{"times":3}'
```

RustHost checks arguments before the handler sees them and results before the caller does. A new operation never needs a change to RustHost.

## What a handler can use

| Need | Use |
| --- | --- |
| Settings and secrets of the operator | `call.settings::<T>()`, `call.secret("name")` |
| Files, for operations of kind `job` | `call.input("slot")`, `call.output("slot", "name.webp", "image/webp")`, `call.work_dir()` |
| Progress | `call.progress("encoding", Some(0.4))`; leave out the fraction unless it was measured |
| Cancellation | `call.check_cancelled()?` in every loop. Stop the work and its helpers promptly |
| Limits | `call.worker_threads()`, `call.remaining()`, `call.max_output_bytes()` |
| Its own data | `call.state_dir()`; lock what you change, because several processes may run |
| Another plugin | `call.nested("other.operation").args(&args).input(…).send::<T>()`, declared under `[[plugins]]` |

Return `CallError::new(code, message)` for failures. The message is shown to operators, so keep paths, secrets and file contents out of it. Standard output belongs to the protocol; write diagnostics to standard error, which RustHost keeps as the plugin's log.

After the five-second cancellation grace period RustHost stops an unresponsive on-demand worker and its helpers. A persistent worker that still answers `ping` keeps running. The caller sees the failure. The worker's slot and any nested call slots stay occupied until the reply or exit.

## Operator Backup

This SDK extension requires a matching engine and Backup build. On engines supporting coordinated Backup calls, only the installed, enabled, on-demand `rusthost-backup` receives this protocol 1 extension. Its operations require operator approval. Use `Plugin::run_backup()` and obtain `call.backup()?` in each handler. Ordinary plugins keep using `run()`. A package probe carries no Backup context. If the engine supplies none, `call.backup()?` refuses the operation.

The `hello.backup` object contains `engine_version`, absolute `data_dir`, `settings_path` and `site_root`, and `stopped`. Use these paths throughout creation, destination checks, preview and recovery. The managed site root includes private application code. Check the whole root for overlaps. Do not infer a configuration file from the worker directory or probe the control socket. Reject exchanges outside the data directory, including replacement of an external settings file. Keep archive verification, ownership checks, explicit scope and overwrite confirmation in the plugin.

The SDK takes the exclusive `runtime/backup.lock` before setting `ready.backup_locked` to true and retains it for the session. The host checks the acknowledgement and lock before dispatch and reaps this worker after one call. Keep the plugin's own staging lock. Never replace either engine lock, `runtime/app/restore.toml` or other engine journals in an exchange.

For `create`, core quiesces the selected running application through the reply. Finish reading the snapshot before returning. Require `stopped` for onion identity, `restore` and `recover`. Preserve the [Backup exchange contract](https://github.com/csd113/RustHost-Plugins/tree/eb286c7269687dba57315846556b27308fc01ae0/rusthost-backup). Write `state/journal.json` before closing the deployment with `state = "restoring"`. Publication of the final deployment decides the exchange. Recovery revalidates the plan and removes the journal only after settling it. For a pending exchange return `outcome` of `completed` or `rolled-back`. Only the engine can report application activation after restart.

## Persistent plugins

With `lifecycle = "persistent"` and an operation of kind `service`, one process runs while the plugin is enabled:

```rust,no_run
use std::time::Duration;

use rusthost_plugin::{Service, protocol::{CallError, ServiceState}};

fn serve(service: &Service) -> Result<(), CallError> {
    service.status(ServiceState::Ready, None, None::<&()>);
    while !service.wait_stopping(Duration::from_secs(1)) {
        // Work, and return an error if it cannot go on. RustHost restarts the
        // plugin with increasing delays, at most five times in ten minutes.
    }
    Ok(())
}
```

A plugin that forwards visitors declares the host service `site-ingress`. With the `streams` feature, `service.stream("site-ingress")` then opens private connections to the public site.
