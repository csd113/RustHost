# Contributing

[Home](README.md) · [Setup](SETUP.md) · [Operations](docs/operations.md)

## Build from source

Install Rust through rustup and native build tools: Visual Studio's C++ workload on Windows, Xcode Command Line Tools on macOS, or a C compiler and build tools on Linux.

```sh
git clone https://github.com/csd113/RustHost.git
cd RustHost
cargo build --locked --release
```

The binary is `target/release/rusthost-engine` (`rusthost-engine.exe` on Windows). The checkout's `rust-toolchain.toml` selects Rust **1.101.0**, also the minimum compiler in `Cargo.toml`. CI uses only that pin. No global rustup default change is needed.

For a local development run with the retained sample site:

```sh
cargo run -- --serve ./docs/fixtures/html_stress
```

## Validate changes

Install the dependency-checking tools once:

```sh
cargo install --locked cargo-deny cargo-audit
```

Run the gates used by the project:

```sh
cargo fmt --all --check
cargo check --locked --workspace --all-targets --all-features
cargo clippy --locked --workspace --all-targets -- -D warnings -D clippy::all -D clippy::pedantic -D clippy::nursery -D clippy::cargo
cargo clippy --locked --workspace --all-targets --all-features -- -D warnings -D clippy::all -D clippy::pedantic -D clippy::nursery -D clippy::cargo
cargo check --locked -p rusthost-plugin -p rusthost-package
cargo test --locked --workspace --all-features
cargo doc --locked --workspace --all-features --no-deps
cargo doc --locked --workspace --all-features --no-deps --document-private-items
cargo build --locked --release --workspace --all-features
cargo deny --locked check advisories bans licenses sources
cargo audit --deny unsound --file Cargo.lock
cargo audit --deny unsound --file tests/fixtures/notes/Cargo.lock
cargo audit --deny unsound --file tests/fixtures/media-workshop/Cargo.lock
cargo audit --deny unsound --file tests/fixtures/rustpost-demo/Cargo.lock
cargo audit --deny unsound --file tests/fixtures/test_app/Cargo.lock
```

The workspace uses the root lockfile. Each standalone guest has its own. Check for a nonzero dependency count in all six reports. The dependency audit runs cargo-deny on the workspace and cargo-audit on each complete lockfile, including optional dependencies. Pull requests to `main` or `rusthost-engine-alpha-1` that change a root, member or guest manifest or lockfile, the toolchain, deny policy or audit workflow run both checks. The weekly schedule covers the default branch only.

[rustfmt.toml](rustfmt.toml) pins both parsing and formatting to 2024. To verify the style explicitly, run `cargo fmt --all -- --check --config style_edition=2024`. Check standalone Rust files outside the Cargo module trees with `rustfmt --check`. The `rusthost` package declares no features. Those of the two library crates are linted together, in one all-feature Clippy run per operating system, and compiled once with their defaults.

`src/tests/plugins/` builds, signs, installs and runs packages of a small fixture program through the real binaries. It needs `rusthost-pack` and the fixture, which `cargo test --locked --workspace --all-features` builds first.

The tests in `src/tests/plugins/apps.rs` and `src/tests/plugins/apps/` that run real applications are ignored by default, because they need separately built WebAssembly components. Build these with the extra target of the pinned toolchain and run them whenever you change `src/app/`, `wit/`, the router or the broker:

```sh
rustup target add wasm32-wasip2
cargo build --locked --release --target wasm32-wasip2 --manifest-path tests/fixtures/notes/Cargo.toml --target-dir target/apps
cargo build --locked --release --target wasm32-wasip2 --manifest-path tests/fixtures/media-workshop/Cargo.toml --target-dir target/apps
cargo build --locked --release --target wasm32-wasip2 --manifest-path tests/fixtures/rustpost-demo/Cargo.toml --target-dir target/apps
cargo build --locked --release --target wasm32-wasip2 --manifest-path tests/fixtures/test_app/Cargo.toml --target-dir target/apps
cargo test --locked --workspace --all-features --test plugins -- --ignored apps::
```

CI builds and runs them on Linux and Windows. The hosted Mac does not, so run them on a Mac yourself. Notes, Media Workshop, Postboard and the test guest each have a standalone manifest. Check each with `cargo fmt --manifest-path <path>/Cargo.toml --check`. The [Media Workshop test](src/tests/plugins/apps/media.rs) uses synthetic stored records to check ownership and cleanup after a restart. The [Postboard test](src/tests/plugins/apps/postboard.rs) checks public reads, owner-only changes and that stale pages and unavailable converters cannot publish drafts. Run [real media conversions](https://github.com/csd113/RustHost-Apps/blob/main/apps/playground/README.md) locally with compatible native packages. Hosted tests need no media plugins.

The guests build for WebAssembly outside the workspace. The code that `wit-bindgen` generates into them contains `unsafe`. The workspace Clippy groups flag `same_length_and_capacity` and `too_many_arguments` in `wit_bindgen::generate!`. The selected restriction lints also flag `mem_forget` in that expansion. The guest code written by hand follows the workspace policy.

Keep unit tests in `src/tests/unit/<subsystem>/`. A module that needs access to private items declares its test file with `#[cfg(test)]`, `#[path = "..."]` and `mod tests;`; do not make items public for a test. Add a test only for a regression, security boundary or contract that nothing else covers, and say which failure it detects. Also validate behavior changes against an isolated data directory using the built binary. Cover the affected paths and, for releases, version/help, Doctor, GET/HEAD, health/readiness, TLS, ranges, caching, compression, path rejection, certificate reuse, and graceful shutdown. Do not use an operator's live data for smoke checks.

CI runs on pull requests to `main` and `rusthost-engine-alpha-1` and on pushes to `main`. For an alpha tip the two independent requests are `gh workflow run CI --ref rusthost-engine-alpha-1` and `gh workflow run audit.yml --ref rusthost-engine-alpha-1`. Both run names identify the event, ref and SHA. A pull request run checks the merge ref. Compare the SHA and individual jobs before relying on a result. Adding `-f skip_macos=true` to a manual CI request after a Mac validated the same commit leaves the required Mac check missing. The skipped job has its own name.

| Required check | What it verifies |
| --- | --- |
| `Quality` | Compiler pins agree, workspace formatting, full strict Clippy and public API documentation on Linux x86_64 |
| `Tests` | Regression tests, doctests, guest formatting and application tests on Linux x86_64 |
| `Platform smoke (linux-arm64)` | Native build checked with the smoke script, package and plugin tests and the Wasm guest suite |
| `Platform smoke (windows-x86_64)` | Native build checked with the smoke script (without signals), package and plugin tests and the Wasm guest suite |
| `Platform smoke (macos-apple-silicon)` | Native Apple Silicon build checked with the smoke script and package and plugin tests. This job omits the Wasm guests; Intel cross-compilation and inspection occur during release verification |

`.github/scripts/smoke.sh <binary>` runs the same checks locally: exit codes, Doctor, health and readiness, GET and HEAD, a custom error page, a port conflict, successful and failed reloads, shutdown and restart. It uses no public network.

The source has no architecture-specific code. Routine CI runs full strict Clippy once on Linux; native builds enforce compiler diagnostics and exercise operating-system-specific code through tests. Run the same strict Clippy command locally on platforms affected by platform-specific changes. The release workflow builds the Intel binary on the ARM64 `macos-26` runner with the macOS SDK, checks its architecture and does not execute it. Release verification also checks the minimum macOS version that the linker recorded, 10.12 for Intel and 11.0 for Apple Silicon. That number is a property of the file, not a promise: RustHost runs in CI on the systems in the table only.

The native Linux ARM64 runner covers that platform. Checkpoint 3’s [accepted Mac measurements](docs/architecture/application-and-plugin-platform.md#142-amendments) supersede the earlier Raspberry Pi wording, including the historical checklist in [#64](https://github.com/csd113/RustHost/issues/64). No Raspberry Pi test is required. Following the [pooling evaluation](https://github.com/csd113/RustHost/issues/71), eligible dynamic applications use pooled allocation with an on-demand fallback (A13).

A build or local smoke check does not establish power-loss recovery or production-load behavior.

## Code and dependency policy

- Keep changes focused. Explain the problem, resulting behavior, and validation in the PR.
- Unsafe code is forbidden. Propagate errors or handle them explicitly; the lint policy rejects unwrap/expect, panic, todo, and unimplemented calls.
- Correct the code instead of silencing a lint. `#[allow]` is denied, and `#[expect]` is not a workaround. A new exception needs the owner's approval: show why a proper fix is impossible, what else was tried, and keep it on the smallest item with a `reason`.
- Never change a version number of a package, format, manifest, schema or protocol. Only the owner decides that, at release time. Unreleased formats are revised in place.
- Correct facts in the documentation freely. Rules, architectural commitments, limitations of a feature and duties of the owner change only with the owner's explicit approval, which is recorded with its date in [section 14 of the specification](docs/architecture/application-and-plugin-platform.md#14-approved-decisions). A commit or an issue that calls something approved does not prove it.
- Explain non-obvious decisions in comments.
- Update config types, validation, generated defaults, and user documentation together when settings change.
- Add user-facing changes to the changelog. Preserve historical entries as records of their releases.

The manifest denies compiler warnings and Clippy's `all`, `pedantic`, `nursery` and `cargo` groups across the library, CLI, tests and build script. Selected restrictions cover casts, unchecked indexing and string slicing, early process exit, discarded errors and lint attributes. Server code also checks arithmetic and discarded must-use results. The latter check extends to service supervision, shutdown and site reloads. One exception exists, for the independent flags of a connection in `src/server/handler/mod.rs`. An expectation that is no longer needed fails the build.

[clippy.toml](clippy.toml) guards against blocking Tokio lock calls, holding watch or per-IP map borrows across an await, and argument parsing that panics on invalid Unicode. Review filesystem calls, task ownership and shutdown paths manually. Check individual restriction rules with the pinned `cargo clippy --explain clippy::LINT_NAME` before enabling them. Some conflict or prescribe unrelated module and formatting choices.

[clippy.toml](clippy.toml) lists the names that need incompatible dependency versions. New duplicate names in the production graph still fail Clippy. [deny.toml](deny.toml) skips only `syn`, `windows-sys` and `base64` in its duplicate report. The last two rows list the 15 names approved on 2027-01-01 in [decision A17](docs/architecture/application-and-plugin-platform.md#142-amendments).

| Crates | Why the versions differ |
| --- | --- |
| `hashbrown`, `syn` | DashMap, gimli and indexmap use different hashbrown versions. Derive macros use syn 2 and 3. |
| `windows-sys` | On Windows x86-64, mio and Wasmtime use 0.61. Wasmtime’s cache resolves 0.101 through `directories` and `dirs-sys`. The signing tools also require 0.101 through `rtoolbox`. |
| `base64` | Wasmtime’s cache needs 0.22 and pem needs 0.23. |
| `embedded-io` | Clippy sees both optional postcard dependencies (0.4 and 0.6) in the lockfile. Neither is built. |
| `digest`, `block-buffer`, `crypto-common`, `cpufeatures` | Wasmtime 52 uses sha2 0.10, which requires digest 0.10. Argon2 0.6 uses blake2 0.11 with digest 0.11. The digest families require different buffer and crypto crates. On x86, sha2 and Argon2 require cpufeatures 0.2 and 0.3 respectively. |
| `windows`, `windows-collections`, `windows-core`, `windows-future`, `windows-implement`, `windows-interface`, `windows-link`, `windows-numerics`, `windows-result`, `windows-strings`, `windows-threading` | sysinfo 0.40 requires windows 0.62 for resource monitoring. process-wrap 11.1 requires 0.101 for job objects. Tokio 1.55 also requires windows-link 0.101 while parking_lot_core uses 0.2. |

Cargo cannot unify these requirements. Downgrading or dropping cache support, resource monitoring or job control would defeat the upgrade or remove required functionality. Use `cargo tree --locked --target all --duplicates` to check the dependency paths. Remove exceptions as upstream requirements converge.

Follow the latest stable Wasmtime release with default features disabled. Each additional feature adds code to every binary and requires approval. The compilation cache depends on `option-ext` through `directories` and `dirs-sys`. The MPL-2.0 exception applies only to `option-ext 0.2.0`.

There are no advisory exceptions. The `Active dependencies (cargo-deny)` job checks what RustHost builds. Five `Full lockfile` jobs identify the lockfile they audit and include optional crates that are never compiled.

The `zip` crate only makes archives for tests. `rusthost-package` writes and reads packages with its own strict code, so that the bytes the server checks are the bytes it unpacks.

Both [server TLS](src/server/tls/mod.rs) and [plugin HTTPS downloads](src/plugins/installation/fetch.rs) explicitly select the AWS-LC provider in Rustls. Downloads use the operating system’s certificate authorities. The build can use a compatible local AWS-LC installation or compile the bundled native sources. No AWS account or service is required.

## Find the code

| Location | Responsibility |
| --- | --- |
| `src/main.rs`, `src/cli/` | Process entry, arguments, help and exit handling |
| `src/host/config/` | Settings types, validation and the generated file |
| `src/host/lifecycle/` | First run, startup, service supervision, maintenance, reloads and shutdown |
| `src/host/runtime/` | Shared status, metrics, shutdown signal, transfer deadlines and single-job queue |
| `src/platform/os/` | Browser launch, local time and Windows integration |
| `src/platform/storage/` | Data directory layout, safe file publication and private directories |
| `src/platform/logging/` | Application and access logs, rotation and recovery |
| `src/server/` | Listener plan, admission, HTTP handling, files and redirects |
| `src/server/site/` | Site scans, favicon and error pages for each site generation |
| `src/server/tls/` | Manual and self-signed certificates |
| `src/app/` | WebAssembly runtime, database, files, jobs and tasks. `lifecycle/` handles activation and package changes. `web/` handles requests, forms and sessions |
| `src/plugins/` | Plugin engine and management. `installation/` handles packages and sources, `calls/` brokers requests, `jobs/` schedules work and `supervision/` manages processes |
| `src/plugins/integrations/` | Core coordination for Tor and Backup & Restore |
| `src/management/` | Shared requests, control socket and client. `diagnostics/` contains Doctor and the console reports |
| `src/admin/` | Separate administration listener, account and router. `actions/` handles requests from the embedded page in `web/` |
| `src/console/` | Dashboard, pages, keys and scrolling |
| `crates/rusthost-package/` | Package container, manifests, schemas, signatures and `rusthost-pack` |
| `crates/rusthost-plugin/` | Plugin protocol and SDK |
| `wit/` | The host API of applications |
| `src/tests/unit/` | Unit tests grouped by subsystem and linked from the modules they cover |
| `src/tests/plugins/`, `tests/fixtures/` | Plugins and applications end to end, the program inside the test plugins, and a misbehaving application |
| [RustHost-Apps](https://github.com/csd113/RustHost-Apps) | Standalone applications and build guides, including the plugin Playground |
| `.github/` | Smoke check, quality, audit and release automation |

Core never knows an operation of a plugin. Everything the broker checks comes from the manifest and schemas of the installed package. The [platform specification](docs/architecture/application-and-plugin-platform.md) is the contract for packages, the protocol and management.

`host::lifecycle` starts and stops services. Services publish status to `host::runtime` for `management::diagnostics`, `console` and `admin` to read. `platform::storage::layout` names the paths RustHost manages. Startup and diagnostics share the listener plan in `server::plan`.

The CLI, console and web admin use `management` for application and plugin changes. The binary owns `cli` and starts the host through the library’s `rusthost::lifecycle` export. The library exists for `rusthost-engine` and is not a stable API.

### Data formats and migrations

RustHost has no database of its own. Each application has one, in the private folder `app-data/<app-id>/`, which also holds the reserved `_rusthost_` tables. Their layout is defined once, in `src/app/database/schema.rs`. Version 1.2.1 had no database, so there are no old schemas to migrate.

Before the first release, revise that layout in place. After it, keep every migration of RustHost's own tables in a single `databasemigration.rs`. The SQL files of an application are something else and stay out of it. A format that RustHost does not support must stop with an explicit error and leave the data as it was.

The 10 files in `docs/fixtures/html_stress/` are a small sample site.

## Submit and release

Open a focused pull request and let the required checks pass before merging. Do not bypass protected-branch requirements. Include reproduction steps for bugs; avoid putting secrets or private site data in issues or logs.

For a compiler upgrade, update `rust-toolchain.toml` and `rust-version` in `Cargo.toml` together, then run the gates above. Workflows read `rust-toolchain.toml`, and `Quality` fails if the two disagree.

Release tags follow these rules: the `v` tag matches the package version, `CHANGELOG.md` has a `[vX.Y.Z]` entry, and the commit is on `main`. A tag that breaks a rule publishes nothing.

The release workflow builds five targets from that commit. Each binary must contain the expected version, commit and target. Native binaries and the Linux ARM64 package must also serve the sample site; the macOS Intel binary is inspected, not executed. The workflow then publishes the five ZIPs with one verified `SHA256SUMS.txt`. Each ZIP holds the binary, the README with its images, and LICENSE. Versions with a suffix such as `-alpha.1` are marked as pre-releases.

To rehearse a release without publishing, run `gh workflow run Release --ref <branch>`. The packages stay available as workflow artifacts for seven days. Tagging and publishing are separate release actions.

The ZIPs are not code-signed or notarized; the checksums show only that a download is complete. Official plugins use immutable GitHub releases. See [section 10.6](docs/architecture/application-and-plugin-platform.md#106-official-releases-and-custom-signing-keys) for the separate publication and installation checks.

The ZIP contains the README and its images. Keep links to other documents in the README pointed at the corresponding files on GitHub.

The macOS Intel ZIP for v1.2.0 was published after the other builds. Its checksum is attached separately to that historical release. [Release v1.2.0](https://github.com/csd113/RustHost/releases/tag/v1.2.0)
