# Build a portable RustHost plugin

A component provider answers approved operations from the [existing RHA jobs API](rha-agent-guide.md#optional-plugins-and-jobs). Build **one** WebAssembly component and distribute the same `.rhp` bytes across compatible macOS, Windows and Linux hosts. Use the [native SDK](../crates/rusthost-plugin/README.md) for persistent services, ingress, nested calls, private plugin settings or system integration.

## Contract and revision

Use the [plugin WIT](../wit/plugin/plugin.wit), world `plugin`, package `rusthost:plugin@1.0.0`. The engine uses Wasmtime 52.0.1, the synchronous WebAssembly Component Model ABI and a restricted WASI Preview 2 link surface. The plugin interface is independent of [app.wit](../wit/app.wit). Pin both `rusthost-plugin` and [rusthost-pack](../crates/rusthost-package/README.md) to the full Git revision of the engine checkout containing this guide. Obtain it with `git rev-parse HEAD` in RustHost. Keep that revision in your build instructions and lockfile.

## Minimal provider

Use Rust 1.101.0. Create a directory with `Cargo.toml`, `src/lib.rs`, `plugin.toml`, `schemas/text.json`, a `README.md` describing the operation and a `LICENSE`. Substitute the engine commit for `<revision>`. For a local build you can replace the Git fields with `path = "/absolute/path/to/RustHost/crates/rusthost-plugin"`.

`Cargo.toml`

```toml
[package]
name = "echo"
version = "0.1.0"
edition = "2024"

[lib]
crate-type = ["cdylib"]

[dependencies]
rusthost-plugin = { git = "https://github.com/csd113/RustHost", rev = "<revision>", default-features = false }
```

`src/lib.rs`

```rust
use rusthost_plugin::component as bindings;
use bindings::{
    exports::rusthost::plugin::operations::Guest,
    rusthost::plugin::types::{Failure, Input},
};

struct Echo;
bindings::export!(Echo with_types_in bindings);

impl Guest for Echo {
    fn check() -> Result<(), Failure> {
        Ok(())
    }

    fn run(operation: String, args: String, inputs: Vec<Input>) -> Result<String, Failure> {
        if operation != "echo.reply" || !inputs.is_empty() {
            return Err(Failure::InvalidArguments);
        }
        Ok(args)
    }
}
```

`plugin.toml`

```toml
format = 1
id = "echo"
name = "Echo"
version = "0.1.0"
description = "Return a short message"
license = "MIT"

[compatibility]
protocol = [1]

[component]
module = "bin/echo.wasm"
interface = "rusthost:plugin@1.0.0"

[[operations]]
id = "echo.reply"
since = "0.1.0"
kind = "request"
callers = ["app", "operator"]
summary = "Return the supplied text"
permission = "Read the message supplied by the caller"
params = "schemas/text.json"
result = "schemas/text.json"
```

`schemas/text.json`

```json
{
  "type": "object",
  "properties": {"text": {"type": "string", "maxLength": 256}},
  "required": ["text"],
  "additionalProperties": false
}
```

Run in the example directory with the matching tools on your path.

```sh
rustup target add wasm32-wasip2
cargo build --release --target wasm32-wasip2
rusthost-pack plugin --manifest plugin.toml \
  --binary target/wasm32-wasip2/release/echo.wasm --target wasm32-wasip2 --out dist
rusthost-pack inspect dist/echo-0.1.0-wasm32-wasip2.rhp
rusthost-engine package validate dist/echo-0.1.0-wasm32-wasip2.rhp
```

For a local trial, review the unsigned package and approve it only in a test instance.

```sh
rusthost-engine --data-dir ./trial plugin install dist/echo-0.1.0-wasm32-wasip2.rhp
rusthost-engine --data-dir ./trial plugin show echo
rusthost-engine --data-dir ./trial plugin call echo.reply --args '{"text":"hello"}'
```

## Dispatch and permissions

- Register every fully qualified ID in `[[operations]]`. Use `request` for immediate JSON and `job` for queued work. The manifest controls discovery, allowed callers, permission text, versions and [schema checks](architecture/application-and-plugin-platform.md#84-schemas). The host validates arguments before dispatch and results before delivery. Enforce semantic and operation-specific limits inside the provider too.
- The application declares the dependency, version range and exact operation list in `[[plugins]]`. An authorized handler calls `jobs::call("echo.reply", r#"{"text":"hello"}"#)`. The host checks the app grant first. An absent grant gives `not-approved`, including when an optional dependency was unavailable at approval. For an existing grant, a removed installation gives `not-installed`, a disabled one gives `disabled`. Keep optional features independent. Required dependencies fail closed.
- RustHost checks the component with `check` during installation, including a disabled install, and on enable and restart. Keep it quick and independent of files and optional grants. The compiled program is cached per activation. Each check or run gets a fresh instance, store, host-call budget and memory. No guest state survives. Neither operation registration nor discovery runs guest code.
- `run` receives the exact operation ID, compact JSON and ordered input metadata. Return JSON text or a typed `Failure` (`InvalidArguments`, `LimitExceeded`, `Unavailable`, `Internal`). They become `invalid-arguments`, `limit-exceeded`, `unavailable`, `internal`. A trap normally becomes `plugin-crashed`. Invalid JSON or a schema mismatch becomes `internal`. Keep arguments, user data and secrets out of progress and errors.

## Job files

A job uses the same registration, with `kind = "job"`, distinct schemas as needed and slot declarations on that operation. For example, to accept one to 64 text files and return a single ZIP, add these fields.

```toml
inputs = [{ slot = "source", media = ["text/plain"], min = 1, max = 64 }]
outputs = [{ slot = "archive", media = ["application/zip"] }]
```

1. The app enforces its own account-level access checks. It passes ordered `jobs::Input { slot, file }` entries to `jobs::start`, using private file IDs. RustHost resolves IDs in the calling app's store and checks the operation grant, slots, media types, counts and duplicate IDs. An app must check both the initial result and `jobs::status` after queueing.
2. Import `bindings::rusthost::plugin::host`. Each `Input` contains `slot`, `media`, byte `size` and an opaque `handle`. Use `host::read(input.handle)` once for the whole file. No host path, original name or app file ID crosses the boundary. Treat archive member names as untrusted data.
3. Use `host::open_output("archive", "application/zip")` to obtain a fresh writer. Call `host::write(handle, &bytes)` exactly once, including for empty files. Open multiple outputs in delivery order. An undeclared, reused, stale or wrong-direction handle fails the invocation. The host rejects missing required slots and unfinished writers.
4. Report progress with `host::progress("packing", Some(0.5))` or `None` for unknown fractions. Use finite fractions in 0–1 and single-line stages up to 128 UTF-8 bytes. Check `host::cancelled()` at sensible work boundaries. The engine also interrupts a loop that never polls. Cancellation and expiry report `cancelled` and `timed-out`.
5. Only a successful, validated job publishes results. The app receives file IDs, slots, media types and byte counts together with the result through the existing job transaction. An error, trap or interruption discards staged outputs.

## WASI and entropy

The exact imports depend on the linked Rust code. The host accepts the following WASI Preview 2 interfaces from 0.2.0 through 0.2.12.

- `wasi:cli` environment, exit, stdin, stdout, stderr, terminal-input, terminal-output, terminal-stdin, terminal-stdout and terminal-stderr
- `wasi:io` error, poll and streams
- `wasi:clocks` wall-clock and monotonic-clock
- `wasi:filesystem` types and preopens
- `wasi:random` insecure-seed for hash maps, plus random under the grant below

Only the functions implemented in the linker can be imported. The [shared linker](../src/platform/wasm/wasi.rs) provides clocks, a hash-map seed, empty arguments and environment, no terminals or directories, closed input and discarded output. Its restricted I/O, polling, filesystem and exit stubs supply the adapter's types and refuse unsupported actions. There is no inherited stdio, ambient file access, network, subprocess, device or app host API. Keep the import set minimal. Additional WASI services require an engine contract change.

For secure random numbers, declare the following host service. Set `required = true` only if installation without the grant must fail.

```toml
[[host]]
capability = "secure-random"
required = false
reason = "Generate random bytes and UUIDs for approved operations"
```

On `wasm32-wasip2`, Rust `getrandom` uses `wasi:random/random` functions `get-random-bytes` and `get-random-u64`. RustHost uses the OS-backed `ring::rand::SystemRandom`. An undeclared secure import fails validation. An operator may withhold an optional grant with `--without secure-random`. Calling it then stops the invocation with `not-approved`. An OS failure returns `unavailable`, and exhausting the byte or call budget returns `limit-exceeded`. These infallible WASI signatures use host traps to report failures to the broker. Never substitute the WASI hash seed or a predictable fallback. Generate unbiased bounded integers and format UUIDs in the plugin.

## Effective limits

| Per invocation unless specified | Bound |
| --- | --- |
| Component payload | 16 MiB uncompressed, subject to the normal package limits |
| Guest | One memory up to 64 MiB, eight tables of at most 100,000 elements each, 100 core instances. A failed memory growth traps. |
| Host services | 4,096 calls including WASI functions, 64 KiB of secure random bytes in total |
| JSON | 64 KiB of compact UTF-8 arguments, 512 KiB of returned UTF-8 JSON. WIT carries these strings directly. No native IPC frame overhead applies. The RHA's own request, memory and time limits still apply. |
| Job inputs and outputs | Up to 64 in each direction, 4 MiB aggregate in each direction. Slot names up to 128 bytes, media types up to 255. The output limit is also bounded by the plugin's `max_job_output` and the remaining call-tree budget. |
| Execution | Broker request/job concurrency, queues, `request_timeout` and `job_timeout`. Startup uses at most five seconds of guest execution or the shorter request timeout. A separate clock advances Wasmtime epochs every 10 ms while active. |

The normal plugin [settings and approval flow](operations.md#plugins) applies. Smaller operator limits take precedence. Calls can fail with `queue-full`, `timed-out` or `limit-exceeded`. An immediate caller's deadline can expire first. The native worker thread setting supplies no guest threads. CPU and memory of components belong to the engine process.

## Package, review and updates

Use one `[component]` and one module under `bin/`. Omit `[process]`, helpers, settings schemas, nested dependency declarations and services. The packer writes `compatibility.target = "wasm32-wasip2"`. Protocol 1 remains the broker compatibility gate. The component interface must match exactly. A portable release has one catalogue artifact and cannot mix native targets at that version. Use one complete archive SHA-256 across hosts. The content digest printed by the tools covers `package.sums` and differs from the archive hash.

The packer checks the container, inventory, schemas, WebAssembly structure, entry points and import families. Engine validation and activation check typed linkage. In authenticated **Plugins**, review the target, grants, files, publisher and unsigned-package warnings before approving. The normal official provenance, custom signature, publisher and downgrade checks apply. Failed startup restores the previous installation. Disabling, re-enabling or removing follows the existing manager and retains private state. A compatible native process remains a separate package choice.

## General handoff

[General](https://github.com/csd113/RustHost-Plugins/issues/25) already exposes `request`, `digest` and `archive::{create, inspect, extract}`. A local Apple Silicon adapter exercised the existing library with the plugin WIT, an installed unsigned package and an approved test RHA. Its file limits fit the engine bounds above. General must still enforce its own 4 MiB hash limit, ZIP size of 2 MiB plus 64 KiB, 64 entries, 1 MiB per member, 2 MiB expanded total, safe names, CRC and expansion checks.

In RustHost-Plugins, pin this SDK, implement the exports, register and document all 21 requests and four file jobs, map ordered slots, errors and progress, and package the provider. The manifest schema subset requires closed objects. For `validate`, the table operations and the format operations, define a representation for dynamic values in the adapter, such as a bounded JSON string field. Validate its contents in General and account for escaping against both JSON limits. The trial covered four request IDs (text count and the three random operations) and all four file operations. It did not define the production envelopes. In RustHost-Apps, add Playground examples and unavailable-provider handling. Verify the official package separately. Windows and Linux execution remain outstanding.
