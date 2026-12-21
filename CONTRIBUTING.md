# Contributing

[Home](README.md) · [Setup](SETUP.md) · [Operations](docs/operations.md)

## Build from source

Binary users do not need these tools. For development, install Rust through rustup and native build tools: Visual Studio's C++ workload on Windows, Xcode Command Line Tools on macOS, or a C compiler and build tools on Linux.

```sh
git clone https://github.com/csd113/RustHost.git
cd RustHost
cargo build --locked --release
```

The binary is `target/release/rusthost-cli` (`rusthost-cli.exe` on Windows). The checkout's `rust-toolchain.toml` selects Rust **1.100.1**, also the minimum compiler in `Cargo.toml`. CI checks both that pin and current stable. No global rustup default change is needed.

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

[rustfmt.toml](rustfmt.toml) pins both parsing and formatting to 2024. To verify the style explicitly, run `cargo fmt --all -- --check --config style_edition=2024`. Check standalone Rust files outside the Cargo module trees with `rustfmt --check`. RustHost declares no package features, so CI runs the identical default and all-feature Clippy checks once per target and toolchain. Revisit the matrix when adding features.

Add focused regression tests beside the behavior they exercise. Also validate behavior changes against an isolated data directory using the built binary. Cover the affected paths and, for releases, version/help, Doctor, GET/HEAD, health/readiness, TLS, ranges, caching, compression, path rejection, persisted certificate reuse, and graceful shutdown. Do not use an operator's live data for smoke checks.

CI checks formatting and Clippy on Linux and Windows x86_64 with both compilers. Platform builds cover Linux ARM64, macOS Apple Silicon, macOS Intel and Windows, with Clippy on the additional targets. The Intel target cross-compiles on the ARM64 `macos-15` runner with Rust 1.100.1 and the macOS SDK. `file`, `lipo` and `otool` inspect the x86_64 Mach-O without executing it. `Quality` aggregates both matrices. `Tests` checks production compilation, regression tests, doctests and documentation on the pinned Linux toolchain. Docker CI separately builds both architectures and checks container readiness and persistent-volume setup. A build or local smoke check does not establish live Tor, ACME renewal, power-loss recovery, or production-load behavior.

## Code and dependency policy

- Keep changes focused. Explain the problem, resulting behavior, and validation in the PR.
- Unsafe code is forbidden. Propagate errors or handle them explicitly; the lint policy rejects unwrap/expect, panic, todo, and unimplemented calls.
- Explain non-obvious decisions in comments. Keep lint exceptions narrow and give a reason; use the existing `#[expect(..., reason = ...)]` style where appropriate.
- Update config types, validation, generated defaults, and user documentation together when settings change.
- Add user-facing changes to the changelog. Preserve historical entries as records of their releases.

The manifest denies compiler warnings and Clippy's `all`, `pedantic`, `nursery` and `cargo` groups across the library, CLI, tests and build script. Selected restrictions cover casts, unchecked indexing and string slicing, early process exit, discarded errors and lint attributes. Server code also checks arithmetic and discarded must-use results. The latter check extends to service supervision, shutdown and site reloads. Keep each exception on the smallest affected item with a reason. Unfulfilled expectations fail the build.

[clippy.toml](clippy.toml) guards against blocking Tokio lock calls, holding watch or per-IP map borrows across an await, and argument parsing that panics on invalid Unicode. Review filesystem calls, task ownership and shutdown paths manually. Check individual restriction rules with the pinned `cargo clippy --explain clippy::LINT_NAME` before enabling them. Some conflict or prescribe unrelated module and formatting choices.

[clippy.toml](clippy.toml) lists known duplicate crate names required by incompatible Arti/Tor, TLS/ACME, crypto, and derive-macro dependency lines. Unexpected duplicate names still fail the lint. [deny.toml](deny.toml) records the dependency-policy subset. Remove exceptions as upstream versions converge; do not force incompatible libraries onto one version merely to silence a warning.

The existing advisory exceptions cover RSA used by Arti for signature verification (not RSA decryption) and the upstream unmaintained `paste` dependency. Both advisory tools ignore the RSA entry. Cargo-deny skips the `paste` entry, and cargo-audit reports it as an unmaintained warning. Re-evaluate these when upgrading dependencies. Arti 0.49 and RustHost share bundled rusqlite 0.42; Arti requires `<0.43`. Clippy inventories the lockfile's optional Jiff versions through `serde_with`. Cargo-deny's active graph excludes them.

### Open upstream advisories

As of 2026-12-19, `cargo deny` passes and `cargo audit` still fails. Neither finding has an exception.

**[`chrono` 0.4.46](https://rustsec.org/advisories/RUSTSEC-2026-0543.html) — RUSTSEC-2026-0543.** All versions are unmaintained. RustHost now uses `time` for display. [Cargo-deny's default policy](https://embarkstudios.github.io/cargo-deny/checks/advisories/cfg.html#unmaintained) fails on unmaintained direct dependencies. The full audit still warns because [`rustls-acme` 0.15.4 requires `chrono ^0.4.24`](https://github.com/FlorianUekermann/rustls-acme/blob/b74626e54e16019a3056a7421caf1ebb68553b2f/Cargo.toml#L27) for renewal, even when ACME is disabled at runtime. The lockfile also lists an inactive optional dependency from `serde_with` 3.25.0.

Watch for a `rustls-acme` release that removes `chrono`. Switching to `tokio-rustls-acme` 0.11.0 would change the public `tls::Acceptor::Acme` type, handshake I/O and [renewal scheduling](https://github.com/n0-computer/tokio-rustls-acme/blob/4ebb73f52621d2b7d5e434c582e51d6a2fd3cbf6/src/state.rs#L50). Such a migration needs separate cache, issuance and renewal validation.

**[`crypto-bigint` 0.5.5](https://rustsec.org/advisories/RUSTSEC-2026-0387.html) — RUSTSEC-2026-0387.** The lockfile audit fails on this version. RustSec recommends 0.7.9 or newer. Arti 0.49.0 uses [`ssh-key-fork-arti` 0.6.7](https://docs.rs/crate/ssh-key-fork-arti/0.6.7), which selects the 0.13 series of the optional `p256`, `p384` and `p521` crates. These require `elliptic-curve` 0.13. Its locked version 0.13.8 requires `crypto-bigint ^0.5`, excluding the latest 0.7.12. Recheck when Arti's SSH dependency accepts the newer curve crates or drops these optional dependencies.

RustHost enables none of those three curve features. [Cargo tracks weak feature references in the lockfile and metadata](https://github.com/rust-lang/cargo/issues/10801), including the SSH crate's `p256?/std`, `p384?/std` and `p521?/std`. After dependency or feature changes, compare the active trees below with the full audit above. The first tree currently leads to ACME. The second has no active path.

```sh
cargo tree --locked --workspace --all-features --target all -i chrono
cargo tree --locked --workspace --all-features --target all -i crypto-bigint
```

## Find the code

| Location | Responsibility |
| --- | --- |
| `src/main.rs` | Process entry and exit handling |
| `src/cli/` | Binary-only argument parsing, help output and cleanup |
| `src/runtime/` | Startup, shutdown, signals, events, shared status |
| `src/diagnostics/` | Doctor preflight and runtime diagnostics |
| `src/platform/` | Terminal relaunch, browser launch, process and Windows identity integration |
| `src/config/` | Typed settings, validation, generated defaults |
| `src/server/` | HTTP handling, admission, site snapshots, files and redirects |
| `src/tls/` | Manual and development certificates, ACME and its cache |
| `src/tor/` | In-process Arti lifecycle and onion stream relay |
| `src/console/` | Dashboard, input and menus |
| `src/logging/` | File logging and console log buffer |
| `src/persistence.rs` | Atomic publication and cooperating-writer locks |
| `src/io_timeout.rs` | Connection progress and I/O deadlines |
| `.github/workflows/` | Quality, audit, container and release automation |

The 10 files in `docs/fixtures/html_stress/` are a small sample site. `docs/generate-static-stress-site.sh` is an optional Bash generator for a larger manual fixture; its default output is `test-sites/static-stress/`. **It deletes and recreates its output directory.** Use only a disposable output path. Optional Python/ffmpeg support adds media assets.

## Submit and release

Open a focused pull request and let the required checks pass before merging. Do not bypass protected-branch requirements. Include reproduction steps for bugs; avoid putting secrets or private site data in issues or logs.

For a compiler upgrade, update the toolchain, manifest minimum, CI, release, audit, and container pins together, then run the gates above. Keep the release compiler pinned even though CI also checks stable.

The release workflow requires the `v` tag to match the package version and a matching `[vX.Y.Z]` changelog entry. It packages binaries, the README with its images, and LICENSE for five targets. It publishes one verified `SHA256SUMS.txt` covering every ZIP, including macOS Intel. Container automation publishes release version/minor tags and main-branch `edge` builds. Tagging and publishing are separate release actions.

The macOS Intel ZIP for v1.2.0 was published after the other builds. Its checksum is attached separately to that historical release. [Release v1.2.0](https://github.com/csd113/RustHost/releases/tag/v1.2.0)
