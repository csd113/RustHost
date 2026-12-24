# Contributing

[Home](README.md) · [Setup](SETUP.md) · [Operations](docs/operations.md)

## Build from source

Binary users do not need these tools. For development, install Rust through rustup and native build tools: Visual Studio's C++ workload on Windows, Xcode Command Line Tools on macOS, or a C compiler and build tools on Linux.

```sh
git clone https://github.com/csd113/RustHost.git
cd RustHost
cargo build --locked --release
```

The binary is `target/release/rusthost-cli` (`rusthost-cli.exe` on Windows). The checkout's `rust-toolchain.toml` selects Rust **1.100.1**, also the minimum compiler in `Cargo.toml`. CI uses only that pin. No global rustup default change is needed.

For a local development run with the retained sample site:

```sh
cargo run -- --serve ./docs/fixtures/html_stress --no-tor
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
cargo test --locked --workspace --all-features
cargo doc --locked --workspace --all-features --no-deps
cargo doc --locked --workspace --all-features --no-deps --document-private-items
cargo build --locked --release --workspace --all-features
cargo deny check advisories bans licenses sources
cargo audit --deny unsound --file Cargo.lock
```

Audit the lockfile, not `.cargo/audit.toml`: the latter is policy configuration. Confirm the audit reports a nonzero dependency count.

[rustfmt.toml](rustfmt.toml) pins both parsing and formatting to 2024. To verify the style explicitly, run `cargo fmt --all -- --check --config style_edition=2024`. Check standalone Rust files outside the Cargo module trees with `rustfmt --check`. RustHost declares no package features, so CI runs one all-feature Clippy check per operating system. Add a default-feature check when adding features.

Keep tests in `tests/unit/<subsystem>/`. A module that needs access to private items declares its test file with `#[cfg(test)]`, `#[path = "..."]` and `mod tests;`; do not make items public for a test. Add a test only for a regression, security boundary or contract that nothing else covers, and say which failure it detects. Also validate behavior changes against an isolated data directory using the built binary. Cover the affected paths and, for releases, version/help, Doctor, GET/HEAD, health/readiness, TLS, ranges, caching, compression, path rejection, certificate reuse, and graceful shutdown. Do not use an operator's live data for smoke checks.

CI validates each pull request once, then the commit on `main`. Development branches run on request: `gh workflow run CI --ref <branch>`. Every job reads its compiler from `rust-toolchain.toml`.

| Required check | What it verifies |
| --- | --- |
| `Quality` | Compiler pins agree, formatting, Clippy and documentation on Linux x86_64 |
| `Tests` | Regression tests and doctests on Linux x86_64 |
| `Platform smoke (linux-arm64)` | Native build checked with the smoke script |
| `Platform smoke (windows-x86_64)` | Clippy, then a native build checked with the smoke script (without signals) |
| `Platform smoke (macos-apple-silicon)` | Clippy, then a native Apple Silicon build checked with the smoke script; also cross-compiles the Intel binary |

`.github/scripts/smoke.sh <binary>` runs the same checks locally: exit codes, Doctor, health and readiness, GET and HEAD, a custom error page, a port conflict, successful and failed reloads, shutdown and restart. It uses no Tor and no public network.

The source has no architecture-specific code, so Clippy runs once per operating system. Lint each architecture separately if that changes. The Intel binary is built on the ARM64 `macos-26` runner with the macOS SDK. CI checks its architecture and minimum macOS version (10.12; Apple Silicon needs 11.0) but does not execute it.

Pull requests to `main` that change the image also build both containers and check readiness and persistent-volume setup. A build or local smoke check does not establish live Tor, power-loss recovery, or production-load behavior.

## Code and dependency policy

- Keep changes focused. Explain the problem, resulting behavior, and validation in the PR.
- Unsafe code is forbidden. Propagate errors or handle them explicitly; the lint policy rejects unwrap/expect, panic, todo, and unimplemented calls.
- Explain non-obvious decisions in comments. Keep lint exceptions narrow and give a reason; use the existing `#[expect(..., reason = ...)]` style where appropriate.
- Update config types, validation, generated defaults, and user documentation together when settings change.
- Add user-facing changes to the changelog. Preserve historical entries as records of their releases.

The manifest denies compiler warnings and Clippy's `all`, `pedantic`, `nursery` and `cargo` groups across the library, CLI, tests and build script. Selected restrictions cover casts, unchecked indexing and string slicing, early process exit, discarded errors and lint attributes. Server code also checks arithmetic and discarded must-use results. The latter check extends to service supervision, shutdown and site reloads. Keep each exception on the smallest affected item with a reason. Unfulfilled expectations fail the build.

[clippy.toml](clippy.toml) guards against blocking Tokio lock calls, holding watch or per-IP map borrows across an await, and argument parsing that panics on invalid Unicode. Review filesystem calls, task ownership and shutdown paths manually. Check individual restriction rules with the pinned `cargo clippy --explain clippy::LINT_NAME` before enabling them. Some conflict or prescribe unrelated module and formatting choices.

[clippy.toml](clippy.toml) lists known duplicate crate names required by incompatible Arti/Tor, TLS, crypto, and derive-macro dependency lines. Unexpected duplicate names still fail the lint. [deny.toml](deny.toml) records the dependency-policy subset. Remove exceptions as upstream versions converge; do not force incompatible libraries onto one version merely to silence a warning.

The existing advisory exceptions cover RSA used by Arti for signature verification (not RSA decryption) and the upstream unmaintained `paste` dependency. Both advisory tools ignore the RSA entry. Cargo-deny skips the `paste` entry, and cargo-audit reports it as an unmaintained warning. Re-evaluate these when upgrading dependencies. Arti 0.49 and RustHost share bundled rusqlite 0.42; Arti requires `<0.43`. Clippy inventories the lockfile's optional Jiff versions through `serde_with`. Cargo-deny's active graph excludes them.

### Open upstream advisories

As of 2026-12-23, `cargo audit` fails on `crypto-bigint` alone and warns about four unmaintained crates: `chrono`, `humantime`, `bincode` and `paste`. The weekly Dependency Audit reports two results. `Active dependencies (cargo-deny)` covers what RustHost builds, so a failure there needs action. `Full lockfile (cargo-audit)` also covers optional crates that are never compiled, and stays red while the `crypto-bigint` finding is open. Read its output for new entries.

**[`chrono` 0.4.46](https://rustsec.org/advisories/RUSTSEC-2026-0543.html) — RUSTSEC-2026-0543.** All versions are unmaintained. RustHost no longer builds it. The lockfile still lists it as an inactive optional dependency of `serde_with` 3.25.0, so only the full audit warns.

**[`crypto-bigint` 0.5.5](https://rustsec.org/advisories/RUSTSEC-2026-0387.html) — RUSTSEC-2026-0387.** The lockfile audit fails on this version. RustSec recommends 0.7.9 or newer. Arti 0.49.0 uses [`ssh-key-fork-arti` 0.6.7](https://docs.rs/crate/ssh-key-fork-arti/0.6.7), which selects the 0.13 series of the optional `p256`, `p384` and `p521` crates. These require `elliptic-curve` 0.13. Its locked version 0.13.8 requires `crypto-bigint ^0.5`, excluding the latest 0.7.12. Recheck when Arti's SSH dependency accepts the newer curve crates or drops these optional dependencies.

**`humantime` 2.4.0 — RUSTSEC-2026-0542, and `bincode` 2.0.1 — RUSTSEC-2025-0141.** Both are unmaintained with no fixed release. Arti uses `humantime`. `bincode` is a lockfile entry with no active path.

For `crypto-bigint`, RustHost enables none of those three curve features. [Cargo tracks weak feature references in the lockfile and metadata](https://github.com/rust-lang/cargo/issues/10801), including the SSH crate's `p256?/std`, `p384?/std` and `p521?/std`. After dependency or feature changes, compare the active trees below with the full audit above. Neither has an active path.

```sh
cargo tree --locked --workspace --all-features --target all -i chrono
cargo tree --locked --workspace --all-features --target all -i crypto-bigint
```

## Find the code

| Location | Responsibility |
| --- | --- |
| `src/main.rs`, `src/cli/` | Process entry, arguments, help and exit handling |
| `src/lifecycle/` | First run, startup, supervising services, reloads, signals and shutdown |
| `src/runtime/` | What services share: live status, metrics, shutdown signal, transfer deadlines, single-job queue |
| `src/config/` | Settings types, validation and the generated file |
| `src/storage/` | Data directory layout, safe file publication and private directories |
| `src/site/` | Preparing one complete site generation: scan, favicon and error pages |
| `src/server/` | Listener plan, admission, HTTP handling, files and redirects |
| `src/tls/` | Manual and self-signed certificates |
| `src/tor/` | In-process Arti session and onion stream relay |
| `src/logging/` | Application and access logs, rotation and recovery |
| `src/diagnostics/` | Doctor and the reports the console shows |
| `src/console/` | Dashboard, pages, keys and scrolling |
| `src/platform/` | Terminal relaunch, browser launch, local time and Windows integration |
| `tests/unit/` | Tests, in the same folders as the code they cover |
| `.github/` | Smoke check, quality, audit, container and release automation |

Dependencies point one way. `lifecycle` starts services; services publish to `runtime`; `diagnostics` and `console` read it. `storage::layout` names the paths RustHost manages itself, and `server::plan` is the only place that decides which addresses to try. The library exists for `rusthost-cli` and is not a stable API.

### Data formats and migrations

RustHost has no database of its own. Version 1.2.1 had none either, so the engine starts without old schemas to migrate. `rusqlite` is a dependency only to bundle SQLite for Arti, which owns the files in `runtime/tor/arti_cache/`. Do not open or migrate those files.

When RustHost first stores its own data, define the current schema once and keep every later migration in a single `databasemigration.rs`. Keep application and dependency migrations out of it. A format that RustHost does not support must stop with an explicit error and leave the data as it was. Application data will use a private `app-data/` folder beside `site/` and `runtime/`; nothing creates it yet.

The 10 files in `docs/fixtures/html_stress/` are a small sample site. `docs/generate-static-stress-site.sh` is an optional Bash generator for a larger manual fixture; its default output is `test-sites/static-stress/`. **It deletes and recreates its output directory.** Use only a disposable output path. Optional Python/ffmpeg support adds media assets.

## Submit and release

Open a focused pull request and let the required checks pass before merging. Do not bypass protected-branch requirements. Include reproduction steps for bugs; avoid putting secrets or private site data in issues or logs.

For a compiler upgrade, update `rust-toolchain.toml`, `rust-version` in `Cargo.toml` and the `Dockerfile` together, then run the gates above. Workflows read `rust-toolchain.toml`, and `Quality` fails if the three disagree.

Release and container tags follow the same rules: the `v` tag matches the package version, `CHANGELOG.md` has a `[vX.Y.Z]` entry, and the commit is on `main`. A tag that breaks a rule publishes nothing.

The release workflow builds five targets from that commit. Each binary must contain the expected version, commit and target. Native binaries and the Linux ARM64 package must also serve the sample site; the macOS Intel binary is inspected, not executed. The workflow then publishes the five ZIPs with one verified `SHA256SUMS.txt`. Each ZIP holds the binary, the README with its images, and LICENSE. Versions with a suffix such as `-alpha.1` are marked as pre-releases.

To rehearse a release without publishing, run `gh workflow run Release --ref <branch>`. The packages stay available as workflow artifacts for seven days. Container automation publishes release version/minor tags and main-branch `edge` builds. Tagging and publishing are separate release actions.

The macOS Intel ZIP for v1.2.0 was published after the other builds. Its checksum is attached separately to that historical release. [Release v1.2.0](https://github.com/csd113/RustHost/releases/tag/v1.2.0)
