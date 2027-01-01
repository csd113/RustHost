# Changelog

Release history. Older entries describe behavior and validation at the time; use [Setup](SETUP.md) and the [operations reference](docs/operations.md) for current guidance.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).
RustHost uses [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

---

## [Unreleased]

### Fixed

- Backup can restart hosting after closing a slow download. A busy restore keeps its approval for an explicit retry. Recovery checks the published site against the preview if the worker’s reply was lost.
- Static sites keep serving accessible files when the file count is incomplete. Slow readers release compression capacity, and fresh compressed files take priority over live compression. Standalone hosting excludes private RustHost folders.
- Application updates check the database before migration and preserve rollback information through cleanup. Installing older code over retained data requires downgrade approval.
- On-demand plugins retry a failed start with increasing delays. Updates flag missing settings before stopping a working plugin. Abandoned installation reviews release their temporary files.
- The dashboard fits an 80×24 terminal, keeps selected plugin settings visible and asks before clearing a secret. The command line reports the outcome of a change already in progress when interrupted.

## [v2.0.0-alpha.1]

RustHost Engine runs static sites by default. To try it, check the SHA-256 of your platform’s ZIP against `SHA256SUMS.txt`, then extract it into a fresh folder. Run `./rusthost-engine` from the extracted folder (Windows uses `.\rusthost-engine.exe`). Put your site in `rusthost-data/site/` and open http://127.0.0.1:8080.

- **Manage locally.** Use the terminal dashboard or open http://127.0.0.1:9080 on the host. Sign in with `admin` for both fields and change the account under **Account**.
- **Install an application.** Review a portable `.rha` package and approve its permissions before running it. Apps can use WebAssembly, private files and SQLite. Removing an app keeps its data.
- **Choose native plugins.** Use the Tor setup offer for Arti, or run `./rusthost-engine plugin check-updates --source official` and `./rusthost-engine plugin available`. Review the compatible package before installing it with `./rusthost-engine plugin install <id> --source official`. Image and Transcode add media conversion. Native plugins run with your account’s privileges.

**Alpha limits.** Start with a new data folder. There is no import from v1.2.1. Formats may change. Docker and automatic certificate renewal are unavailable. The ZIPs are unsigned and macOS builds are not notarized.

[Setup guide](https://github.com/csd113/RustHost/blob/v2.0.0-alpha.1/SETUP.md) · [Operations](https://github.com/csd113/RustHost/blob/v2.0.0-alpha.1/docs/operations.md)

## Engine alpha change details

### Added

- **Applications.** A site can now be a program: a folder with an `app.toml` and a WebAssembly component that answers requests, with its own SQLite database, stored files, sign-in sessions, background tasks, and calls to installed plugins. It runs in a sandbox with limits you set. `app approve`, or the console's new Application page, shows what it may do and starts it. Until then, and for every other folder, the site is static as before. See [Applications](docs/operations.md#applications) and the [notes example](https://github.com/csd113/RustHost-Apps/blob/main/notes/README.md).
- **Application packages (`.rha`).** `package build` makes one file of an application, always the same one from the same folder. `app install`, `update` and `downgrade` check it, show what it may do and ask, and an interrupted or failed change is undone together with its database. `app remove` keeps the data, `app delete-data` deletes it, and both ask for the administrator password. The console and the administration page can do the same, and a package in an empty site folder is found at the next start. New settings: `[packages] max_app_size` and `build_folders`. See [Packages](docs/operations.md#packages).
- **Application review.** Select optional grants and edit application settings and secrets in the console. Review the runtime, operations, changed requirements and data impact before approval. The administration page can take a missing dependency to a separate plugin review using a previously checked catalogue. Plugin changes show direct and indirect application impact.
- **[Portable Notes](https://github.com/csd113/RustHost-Apps/blob/main/notes/README.md).** Keep originals, see progress and download results from a private history of text copies. A developer can package the optional SDK test fixture separately.
- **[Playground](https://github.com/csd113/RustHost-Apps/blob/main/playground/README.md).** Try optional plugin operations and bounded, manually started per-plugin stress runs. Convert JPEG or PNG to WebP and video to WebM separately or together with independently installed native plugins. [Media Workshop](https://github.com/csd113/RustHost-Apps/blob/main/media-workshop/README.md) packages both controls with private accounts, progress, cancellation and a persistent gallery.
- **[Postboard](https://github.com/csd113/RustHost-Apps/blob/main/rustpost-demo/README.md).** Install a public feed, register and share text with no native plugins. Enable Image for WebP attachments including animated GIF conversions, or Transcode for WebM video. Authors can track conversions, edit posts and remove them.
- A file in the site folder itself that ends in `.rha` is never served. Deeper ones are ordinary downloads.
- **Administration page.** A page for your browser at `http://127.0.0.1:9080` shows the state of RustHost with live charts, and manages the application, plugins, sources, settings and Tor hosting. It has its own listener and account, answers only on this computer unless you configure a private address with HTTPS and another sign-in, and is never part of the site or Tor. `[admin]` in `settings.toml`, the commands `admin status`, `set-login` and `reset-login`, and a console page belong to it. See [operations](docs/operations.md#administration-page).
- **Plugins.** Optional native programs, packaged as `.rhp` files, can be installed, updated, configured and called from the command line and the console's new Plugins page, offline, from immutable GitHub releases or from signed custom catalogues. Failed updates are undone, and static hosting works independently. A required plugin failure closes its application until recovery. See [operations](docs/operations.md#plugins).
- **Tor hosting with the optional Arti plugin.** The first start of the dashboard offers to install it, a new Tor page and `tor status` show how it is doing, and `tor install` selects a compatible stable release from the official source. Use `plugin install` for a custom publisher or offline file. Nothing is downloaded without a yes. See [operations](docs/operations.md#tor-hosting).
- **Going back to an older plugin version** with `plugin install <id>@<version> --downgrade`. It shows the risk, needs its own confirmation, and restores version, settings and state if the older version does not start. Updates and dependencies never go back by themselves.
- **Official plugins** use immutable GitHub releases with release attestations checked during publication and SHA-256 checked on download. Custom sources still require confirmation for each signing key change. Revoked keys stay revoked.
- Downloads of plugins and catalogues can be cancelled.
- The crates `rusthost-package`, with the packaging tool `rusthost-pack`, and `rusthost-plugin`, the plugin protocol and Rust SDK.
- `[plugins]` and `[packages]` limits in `settings.toml`.
- `[server] response_idle_secs`: how long a visitor may take nothing of a response, 60 seconds by default.
- `plugin show` prints the status a persistent plugin reports and why it stopped, and saving `limits.worker_threads` of a persistent plugin says that it needs a restart.
- Only one RustHost can use a data directory at a time. A second one stops with an explanation.

### Removed

- **Built-in Tor.** RustHost no longer contains Arti. The `[tor]` settings, `--no-tor` and the files in `runtime/tor/` have no function any more. Tor hosting needs the optional plugin above, which starts with a new address.
- **Docker.** The image, its settings and the publishing workflow are gone. Images of earlier releases are unchanged.
- **Automatic certificates.** RustHost no longer requests or renews Let's Encrypt certificates. Use your own certificate or a TLS-terminating proxy.
- The Diagnostics page, the extended Doctor checks and `doctor.log`. `doctor` and the Doctor page remain.
- Opening a terminal window when RustHost is started without one.
- The count of unique visitors. Requests and errors are still counted.
- The import of the older self-signed `.crt` and `.key` pair.
- These settings: `[tor]`, `[tls.acme]`, `server.trusted_proxies`, `site.enable_png_favicon` and `logging.filter_dependencies`. **They are not ignored:** RustHost does not start with a settings file that contains one of them, names it and leaves the file unchanged. A PNG favicon needs no setting now, and records of dependencies are always left out of the log.

### Changed

- Reworded browser administration to clarify sign-in, permissions, package reviews, plugin trust and what happens to saved data during updates, downgrades and removal.
- **The program is now `rusthost-engine`** (`rusthost-engine.exe` on Windows) instead of `rusthost-cli`. Release ZIP names change to match.
- Release builds of `rusthost-engine` and `rusthost-pack` trim local source paths where Cargo can. Packaging refuses to reuse a staging folder or ZIP that could contain files from a previous build.
- The console and Doctor report the listener that is running separately from the addresses startup would try. Long console pages scroll.
- Reload requests that arrive during a static scan or application reload combine into a single follow-up run. Application reloads skip the extra static scan.
- HTTP to HTTPS redirects accept the names in the active certificate.
- `--config` and `--data-dir` print a warning when `--serve` makes them irrelevant.
- Visitor-facing failures now use one policy. An unreadable directory listing or favicon gives the same status and custom error page as an unreadable file. Every request is counted once; 404 counts as a request, and other 4xx and 5xx responses count as errors.
- First run no longer leaves lock files beside `settings.toml` or in `site/`.
- Reorganize the source by responsibility and move tests to `tests/unit/`.

### Fixed

- Application reloads track the approved version of an unpacked folder. Reviews expire consistently, kept databases are checked on installation, and optional capabilities and plugins with the same name can be selected independently.
- Settings and secrets must pass their declared constraints and fit the files RustHost can read back. A failed validation leaves the prior file intact.
- Applications can use the full form limit. Reading a request body, keeping uploads and counting sign-in attempts now respect the configured limits even at capacity. If saving a job result fails, RustHost retries with a compact failure and its follow-up task. Notes records copies even when they finish before registration.
- Plugin calls respect queue closure, time spent waiting or starting, and slots still occupied after cancellation. Persistent workers retain startup values for settings that require a restart. Later saves keep the restart reminder until those changes take effect or are reverted. Services waiting on indirect dependencies can start after repairs. The Rust SDK reports oversized replies without leaving callers waiting.
- Applications with no public directory can pass readiness checks. Static files respect repeated encoding and validator headers and return `406` when none of the available representations is acceptable.
- Browser administration keeps edits made while saving, reports cancellation and refresh failures, and shows the latest permissions on review. Settings and the theme switch fit narrow screens with larger text. Skipping the Arti offer stays local.
- Package builds check the compiled handler before publication, verify the checked manifest and component against the archive and reject an output folder inside the input tree before creating it.
- Application approval checks plugin availability again. A waiting review protects the data it uses. Mistyping an ID consumes the authorization for permanent deletion.
- Notes returns visitors to sign-in if a restored session has an invalid account ID. The page used to redirect between sign-in and the list of notes.
- Completed job results survive until their follow-up task finishes. Cancelling a staged first installation also frees its temporary browser upload.
- On Windows a newly built application package can be signed while the builder still holds its checked copy. The builder closes its writer before returning the package.
- Managed sites reject paths that overlap private storage. Restored file deletions, package recovery and permanent data deletion check the complete operation before changing data.
- Installed applications verify the approved package on reload and restart. A handler requires approval even without routes. Retained data requires a matching owner, migrations require database permission and queued tasks honor the current grant.
- Plugin calls check the approved recipient and operations. Installation checks catalogue provenance, platform and protocol before launch. A local-only review stays offline. Damaged plugin state leaves independent administration and applications available.
- Native starts use a verified package copy. Package builds and signing use exclusive staging and refuse linked or special source entries.
- A restored account cannot enable remote factory-password access.

- A terminal that nobody reads, for example a paused one, no longer stops the server and its shutdown.
- RustHost no longer uses a whole CPU core and ignores SIGTERM after its terminal has disappeared. It closes the dashboard and keeps serving.
- Downloads are no longer cut off when a visitor pauses for more than five seconds, neither directly nor behind a plugin.
- A passing shortage of file descriptors no longer ends the private connection between RustHost and a running plugin.
- An unsigned plugin package no longer gets the settings, secrets and state of another unsigned package with the same ID unless you add `--reuse-data`.
- A failed startup, or a stop request during startup, now stops every service that had started and releases its ports.
- A signed local package is recognised by the keys you already trust, and key IDs are shown. Both failed because the ID was never read from a key.
- Log rotation counts the size of an existing file. A failed reopen no longer pushes out older backups, and lost lines are counted and reported at a limited rate.

## [v1.2.1] — 2026-12-23

**Legacy RustHost:** This is the final release of the standalone static-site hosting appliance before RustHost is developed into a modular hosting engine.

### Added

- Optional automatic site rescans with a configurable interval; manual rescans remain available and serving continues during scans.

### Changed

- Update to Rust 1.100.1, Rust edition and Rustfmt style edition 2024, Arti 0.49.0 and bundled SQLite via rusqlite 0.42.0.
- Reorganize CLI, diagnostics, platform, runtime and HTTP response modules; separate HTTP, Tor and console ownership.
- Enforce strict Clippy and formatting across supported targets; expand CI platform checks and document upstream advisory constraints.
- Simplify the homepage and consolidate release checksums.
- Stop recording visitor IP addresses, forwarded addresses, request URLs, referrers, user agents and Tor identifying details; retain only non-identifying HTTP access-log fields, with onion access logging disabled and visitor counts kept in memory.
- Refresh HTTP, TLS and runtime dependencies. Update Serde to 1.0.230 and serde_json to 1.0.157 to address three deserialization advisories.
- Use `time` for application and access logs, Doctor reports, and site file dates. This removes RustHost's direct use of unmaintained `chrono`. ACME renewal still depends on it.

### Fixed

- Bound live compression and validate precompressed sidecars before serving them.
- Keep detailed service status internal and preserve the standalone Tor ingress shutdown grace.
- Check only active log directories for readiness. A one-shot server with logging disabled can now return `READY` without a logs directory.
- Omit unrepresentable HTTP dates, report failed directory reads and response construction, and surface listener failures during graceful shutdown.
- Reject invalid argument encoding and invalid index filenames before startup.
- Keep local listeners responsive while Windows applies permissions to Tor state and cache directories. Reject linked Tor directories before applying permissions.
- Report the bound HTTP, HTTPS, redirect and Tor ingress addresses and listener states. Report certificate issuance and renewal separately from HTTPS availability.
- Close listeners at shutdown and let active HTTP responses finish within the configured grace period. Apply the configured Tor grace period to active onion streams and clear the onion address while reconnecting or stopping.

## [v1.2.0] — 2026-11-08

### Changed

- Use Rust 1.99.1 for source builds, CI, and releases. Downloaded binaries do not require Rust.
- Upgrade built-in Arti/Tor to 0.48.0 and refresh dependencies. Keep bundled rusqlite on 0.40.2 because Arti requires `<0.41`; 0.41.1 is incompatible.
- Deny all, pedantic, nursery and cargo Clippy groups, with relevant Rust 1.98/1.99 additions and selected restriction lints; check Linux and Windows in CI.
- Replace the blanket duplicate-dependency lint suppression with an explicit per-crate compatibility inventory and remove obsolete lint and dependency-policy exceptions.
- Replace unmaintained rustls-pemfile with rustls's supported PEM parser while retaining bounded input, key/certificate validation and expiry checks.

### Fixed

- Make log shutdown destructuring explicit under the new rest-pattern lint.
- Compile directory flushing only on Unix, preserving file sync on Windows and directory durability checks on Unix without no-op lint suppressions.
- Align package and fallback versions with 1.2.0; simplify setup around downloading one binary and consolidate current operations guidance.

### Removed

- Remove obsolete documentation plans, audits, migration notes, and diagrams; retain current guidance and historical release notes.
- Retire project-owned Rust unit/integration test harnesses and development-only dependencies, plus local Playwright ignore infrastructure. Preserve the 10 static-site fixture files under `docs/fixtures/html_stress/`, reusable generators, and all production safeguards.

### Validation

- Windows Rust 1.99.1 optimized build, strict Clippy, formatting, dependency policy checks, and 23 isolated HTTP/TLS/CLI/persistence/shutdown release probes passed. Linux/Windows lint and Linux ARM64/macOS/Windows build jobs also passed on the upgrade code before this documentation cleanup. Live Tor, ACME issuance, and power-loss recovery were not validated. See [Contributing](CONTRIBUTING.md) for current validation commands and lint policy, and the [operations reference](docs/operations.md) for remaining limitations.

---

## [v1.1.0] — 2026-09-29

### Added

- Automatic GHCR Docker images for Linux AMD64 and ARM64, with release and main-branch tags, native builds, readiness smoke tests, SBOMs, and build provenance.
- A multi-stage Dockerfile with a non-root runtime, persistent `/data` volume, container-ready settings, and readiness health check; documented deployment and volume permissions.

### Changed

- Upgraded the bundled Arti/Tor stack from the last release's 0.42 to the newest published 0.46.0; retained Rust 1.91 as the minimum supported toolchain.
- Refreshed all direct dependency requirements and the lockfile to the newest resolvable stable releases, including rcgen 0.14.10, toml 1.1.6, and 23 transitive updates. SQLite remains on rusqlite 0.39 because Arti 0.46 requires `<0.40` and Cargo permits only one SQLite native-library version.
- Included the accumulated application refactoring and robustness improvements since v1.0.0: atomic state publication, consistent site-generation reloads, bounded scans and visitor tracking, and explicit transfer deadlines.

### Fixed

- Made the diagnostics version assertion follow the package version and refreshed the fallback version for this release.
- Included Windows build/runtime compatibility fixes and the accumulated startup, shutdown, TLS identity persistence, and diagnostics improvements since v1.0.0.

### Validation

- Enforced formatting, workspace tests, and strict Clippy across all targets/features with warnings, all, pedantic, nursery, and cargo lint groups denied.

---

## [v1.0.0]

### Added

- Added `rusthost-cli doctor` for fast preflight checks of config, paths, network listeners, TLS, Tor, favicon setup, and logging, with bounded deep checks available in the TUI.
- Added `rusthost-cli --version` build metadata output, including the RustHost version, build profile, short commit, and target triple.
- Added built-in `GET`/`HEAD` operational endpoints at `/health` and `/ready` for service monitoring and readiness checks.
- Added first-class favicon handling from `[site].favicon`, serving `/favicon.ico` by default and optional `/favicon.png` when PNG favicon support is enabled.
- Added a full-screen TUI menu with dedicated Home, Logs, Doctor, Diagnostics, Tor, Network, Site, Settings, and Help pages.

### Changed

- Promoted RustHost to `v1.0.0` and refreshed the bundled Arti Tor stack to `0.42`.
- Expanded the main dashboard to show uptime, unique visitor counts, transient status notices, accurate active site paths, and a direct shortcut into the menu.
- Improved headless and first-run output so generated paths, site/runtime directories, and startup messaging reflect the active `--data-dir` instead of assuming the default layout.
- Reworked the setup and README docs around current 1.0.0 behavior, including favicon configuration, headless operation, and a repeatable release-validation command set.

### Fixed

- Fixed nested menu navigation so page-local controls stay on the current page, `Esc` backs out safely, and `Q` only enters shutdown from the dashboard or menu index.
- Fixed diagnostics and support flows so the Diagnostics page can refresh its snapshot, clear transient notices, and degrade cleanly when clipboard support is unavailable.
- Fixed the dashboard, diagnostics, doctor output, and settings views to report custom data-directory paths consistently for `--data-dir` deployments.
- Fixed headless startup behavior to avoid stray interactive-console assumptions and keep service-style runs clean.
- Fixed TUI shutdown and log viewing polish with an explicit shutdown-in-progress screen and cleaner recent-log rendering.

### Security / Hardening

- Hardened readiness checks so `/ready` fails closed until startup is complete and the active data, site, and log directories are actually usable.
- Hardened favicon serving so custom favicon paths cannot escape the site root through traversal or symlink tricks.
- Hardened redirect handling to reject malformed or unconfigured `Host` values and ignore spoofed forwarded-host headers when building HTTPS redirect targets.
- Hardened request parsing and diagnostics with explicit oversized-header rejection, safer bind-error reporting, and more predictable listener readiness checks.

### TUI / UX

- Added a dedicated Network page with local listener checks and HTTPS/redirect status that distinguishes disabled settings from actual runtime problems.
- Added a dedicated Doctor page that summarizes PASS/WARN/FAIL readiness checks and can run bounded deep checks without leaving the console.
- Added a dedicated Diagnostics page for compact operator snapshots that can be refreshed and copied for troubleshooting.
- Added dedicated Site, Settings, Tor, and Help pages so operators can inspect primary site files, effective runtime settings, Tor status, and console guidance without leaving the TUI.

### CLI / Diagnostics

- `rusthost-cli doctor` intentionally writes `doctor.log` under the active runtime log directory so preflight output can be retained alongside other operator diagnostics.
- `/health` is routed ahead of static files, returns `OK`, and stays available even when no matching site file exists.
- `/ready` returns `READY` only when RustHost startup has completed and runtime directories remain accessible; otherwise it returns `503` with a short reason.

### Validation

- Documented a release-readiness command set in `README.md` covering formatting, Clippy, tests, a CLI build, `--version`, and `doctor --data-dir ./tmp-release-check`.
- Documented using an isolated temporary data directory when manually verifying `/health` and `/ready` for release validation.

---

## [v0.1.3.1]

### Changed

- Simplified the generated data directory so fresh installs now create `site/`, `settings.toml`, and a single `runtime/` tree for logs, TLS state, and Tor state instead of scattering runtime-owned folders at the top level.

---

## [v0.1.3]

### Simplified updates

- Added stronger static-file delivery polish with `Last-Modified` revalidation, precompressed asset sidecar support (`.br` / `.gz`), and a lighter-weight identity streaming path for common uncompressed responses.
- Moved the initial site scan off the startup critical path, skipping it in headless mode so the server can begin accepting traffic sooner.
- Added a shared reload path that also responds to `SIGHUP`, making headless deployments easier to operate without relying on the interactive dashboard.
- Improved headless runtime output so startup summarizes HTTP/HTTPS/site/Tor state, and Tor now logs the full onion address explicitly when it becomes ready.
- Removed a small hot-path allocation from `Accept-Encoding` parsing by switching quality-value parsing to a fixed-width stack-only loop.
- Reworked listener lifecycle management so HTTP, HTTPS, and redirect servers continuously reap completed connection tasks instead of retaining them until shutdown.
- Moved access-log disk writes onto a bounded background worker, preventing request handling from blocking on synchronous access-log I/O and surfacing dropped-log backpressure when the queue overflows.
- Hardened HTTPS redirect startup by validating redirect configs up front and requiring the redirect listener to bind successfully before startup continues.
- Switched generated defaults to safer production behavior by disabling automatic port fallback and built-in Tor until an operator explicitly enables them.
- Made graceful shutdown budgets configurable and applied them consistently to HTTP, HTTPS, redirect, and Tor drain behavior so normal restarts are less likely to cut off slow transfers.
- Made HTTPS startup fail closed so TLS configuration or HTTPS bind failures now stop startup instead of silently falling back to insecure HTTP-only serving.
- Fixed Tor's internal upstream address selection so onion traffic always connects back through loopback when the public listener is bound to `0.0.0.0` or `::`.
- Moved per-request filesystem path resolution onto Tokio's blocking pool to avoid starving the async runtime under slow-disk or hostile request load.
- Tightened connection admission so HTTP, HTTPS, and redirect listeners reject overflow immediately instead of holding accepted sockets open while waiting for permits.
- Completed the shared response hardening path so redirects, `OPTIONS`, `405`, `304`, and other non-file responses now receive the full security-header set consistently.
- Added automatic `Onion-Location` headers on clearnet HTTPS responses when the built-in Tor onion service is ready, so supporting browsers can surface the `.onion` version of the current page.
- Re-enabled built-in Tor by default for newly generated configs and shortened the default Tor shutdown drain window from 30 seconds to 5 seconds.
- Wired `site.error_503` into runtime serving and preload custom error pages at startup with size limits, removing per-request reloads and dead config.
- Improved access-log accuracy by recording real `Content-Length` values when known and `-` when a streamed/compressed size is not known ahead of time.
- Made compression more production-friendly by honoring `Accept-Encoding` quality values and skipping obviously poor candidates such as tiny or already-compressed assets.
- Hardened private filesystem creation further by validating directory chains, rejecting symlink hops, and keeping restrictive permissions in place for Tor and TLS state.
- Cleaned up startup and shutdown reliability by draining failed startup tasks, allowing structured access-log reinitialization after shutdown, and holding ACME lifecycle ownership in runtime state instead of a permanent one-shot global.
- Fixed IPv6 listener binding and local URL rendering so HTTP, HTTPS, redirect, dashboard, and localhost flows all handle bracketed IPv6 addresses correctly.
- Corrected the Arti relay timeout behavior so active long-lived transfers are limited by idle time instead of a mistaken full-session wall clock.
- Bounded directory listings during traversal instead of collecting and sorting an entire hostile directory before truncation.
- Expanded test coverage with HTTPS handshake tests, IPv6 HTTP tests, ACME restart lifecycle coverage, redirect handling, proxy IP resolution, custom `503` pages, and connection-limit rejection.
- Added top-of-file file/location reference headers across the codebase, removed stale issue-fix annotations, and continued splitting logic into smaller focused modules.
- Rewrote the README and setup guide to better document production scope, cross-platform behavior, HTTPS/Tor setup, headless operation, and static-hosting-only expectations.
- Removed duplicate setup filename variants so the repository stays clean on case-insensitive macOS and Windows filesystems.

---

## [v0.1.2]

### Added
- **HTTPS support** — RustHost can now serve your site over a secure, encrypted connection (the padlock icon in your browser). Works out of the box with no extra software needed.
- **Automatic self-signed certificates** — when you turn on HTTPS with no other setup, RustHost creates its own certificate for local development. Great for testing on your own machine.
- **Let's Encrypt integration** — RustHost can automatically get and renew a free, trusted certificate from Let's Encrypt so browsers won't show any warnings for your real domain.
- **Bring-your-own certificate** — if you already have certificate files from another provider, you can point RustHost at them directly.
- **HTTP-to-HTTPS redirect** — optionally sends visitors who arrive on the plain HTTP address over to the secure HTTPS address automatically.
- **`[tls]` config section** — new settings in `settings.toml` to control all of the above. If you don't add this section, everything works exactly as before — nothing breaks.
- **Security headers on HTTPS** — secure connections automatically include headers that tell browsers to always use HTTPS for your site in the future.

### Changed
- **Connection handler is now flexible** — the part of RustHost that talks to browsers was updated so it can handle both regular and encrypted connections. Existing HTTP behavior is unchanged.

---

## [v0.1.1]

### Added
- **Depth-bounded `scan_site` BFS** — the directory scanner now stops at 64 levels deep and emits a warning instead of running indefinitely on adversarially deep directory trees.
- **Multiple log rotation backups** — `LogFile::rotate` now keeps up to five numbered backup files (`.log.1`–`.log.5`) instead of one, matching what operators expect from tools like `logrotate`.

### Changed
- **`lib.rs` visibility audit** — handler parsing helpers and onion-address internals are no longer re-exported from the crate root, reducing the public API surface.
- **Comment hygiene** — all internal `fix X.Y` tags have been replaced with descriptive prose so the rationale for each decision is clear to contributors.

---

## [0.1.0] — 2025-07-01

This release resolves all 40 issues identified in the 2026-03-20 security and reliability audit. Every fix is listed below, grouped by the phase it belongs to.

---

### Added

#### Repository & CI (Phase 0)

- **`rust-toolchain.toml`** — pins the nightly channel so every contributor and CI run uses the same compiler. No more "works on my machine" build failures.
- **GitHub Actions CI** — runs build, test, clippy, rustfmt, `cargo-audit`, and `cargo-deny` on Ubuntu, macOS, and Windows on every push and PR.
- **`Cargo.toml` profile tuning** — `opt-level = 1` for dev dependencies speeds up debug builds; the release profile uses `lto = true`, `strip = true`, and `codegen-units = 1` for a smaller, faster binary.

#### HTTP Server

- **Keep-alive via `hyper` 1.x** — migrated from a hand-rolled single-shot HTTP/1.1 parser to `hyper`. Eliminates the 30–45 second Tor page-load penalty that was caused by `Connection: close` on every response.
- **Brotli and Gzip compression** — negotiated via `Accept-Encoding`. Brotli is preferred over Gzip for Tor users since they pay in latency for every byte.
- **`ETag` / conditional GET** — weak ETags computed from file modification time and size. Returns `304 Not Modified` when `If-None-Match` matches, saving a round-trip.
- **Range requests** — supports `bytes=N-M`, `bytes=N-`, and `bytes=-N` suffix forms. Returns `206 Partial Content` or `416 Range Not Satisfiable` as appropriate. Enables audio and video seeking.
- **Per-IP rate limiting** — `DashMap`-backed lock-free CAS loop. Connections beyond `max_connections_per_ip` are dropped at accept time with a TCP RST.
- **Smart `Cache-Control`** — HTML responses get `no-store`; content-hashed assets (8–16 hex characters in the filename stem) get `max-age=31536000, immutable`; everything else gets `no-cache`.
- **Security headers on every response** — `X-Content-Type-Options: nosniff`, `X-Frame-Options: SAMEORIGIN`, `Referrer-Policy: no-referrer`, and `Permissions-Policy: camera=(), microphone=(), geolocation=()`. HTML responses additionally include a configurable `Content-Security-Policy`.
- **`--serve <dir>` one-shot mode** — serve a directory directly without a `settings.toml`. Skips first-run setup entirely.
- **Extended MIME types** — added `.webmanifest`, `.opus`, `.flac`, `.glb`, and `.ndjson`.
- **Combined Log Format access log** — written to `logs/access.log` with owner-only `0600` permissions.

#### Tor / Onion Service

- **Idle timeout fix** (`copy_with_idle_timeout`) — replaced the wall-clock cap (which disconnected active large downloads after 60 seconds) with a true per-side idle deadline that resets on every read or write.
- **`reference_onion` test** — replaced the tautological self-referencing test with an external test vector computed independently using Python's standard library.

#### Configuration

- **URL redirect and rewrite rules** — `[[redirects]]` table in `settings.toml`, checked before filesystem resolution. Supports 301 and 302.
- **Custom error pages** — `site.error_404` and `site.error_503` config keys resolve to HTML files served with the correct status codes.
- **`--config` and `--data-dir` CLI flags** — override the default config and data directory paths. Enables multi-instance deployments and systemd unit files with explicit paths.
- **`--version` and `--help` CLI flags**.
- **`#[serde(deny_unknown_fields)]` on all config structs** — a misspelled key like `bund = "127.0.0.1"` causes a clear startup error instead of silently using the default.
- **Typed config fields** — `bind` is `std::net::IpAddr`; `log level` is a `LogLevel` enum. Invalid values are caught at deserialisation time, not after the server starts.

#### Features

- **SPA fallback routing** — unknown paths fall back to `index.html` when `site.spa_routing = true`, enabling React, Vue, and Svelte client-side routing.
- **`canonical_root` hot reload** — the `[R]` keypress pushes a new canonicalised root to the accept loop over a `watch` channel without restarting the server.
- **Dependency log filtering** — Arti and Tokio internals at `Info` and below are suppressed by default, keeping the log focused on application events. Configurable via `filter_dependencies`.

#### Reliability

- **Exponential backoff for Tor retries** — re-bootstrap retries now use exponential backoff (30 s, 60 s, 120 s, …, capped at 300 s) instead of a fixed linear delay.
- **Shutdown drain per subsystem** — HTTP and Tor drains each have their own independently-bounded timeout (5 s for HTTP, 10 s for Tor) so a slow HTTP drain doesn't steal time from Tor circuit teardown.
- **`percent-encoding` crate** — replaced the hand-rolled `percent_decode` function with the audited upstream crate. Added a null-byte guard specific to filesystem path use.
- **`scan_site` partial failure** — unreadable subdirectories are skipped with a warning instead of aborting the entire scan.
- **`fstat` batching** — `LogFile::write_line` calls `fstat` every 100 writes (instead of on every record) to reduce syscall overhead on active servers.

#### Testing & CI

- **Unit tests for all security-critical functions** — `percent_decode`, `resolve_path`, `validate`, `strip_timestamp`, and `hsid_to_onion_address` all have `#[cfg(test)]` coverage.
- **Integration tests** (`tests/http_integration.rs`) — covers all HTTP core flows using raw `TcpStream`: 200, HEAD, 304, 403, 404, 400, range requests, and oversized headers.

---

### Fixed

#### Critical (Phase 1)

- **Config path traversal** — `validate()` now rejects any `site.directory` or `logging.file` value that is an absolute path, contains `..`, or contains a platform path separator. Previously, `directory = "../../etc"` would cause the server to serve the entire `/etc` tree.
- **Tor port race condition** — replaced the 50 ms sleep used to synchronise the HTTP server's bound port with the Tor subsystem with a `tokio::sync::oneshot` channel. The server sends the actual bound port through the channel before entering the accept loop. Previously, on a loaded system, the race could be lost silently, causing every inbound Tor connection to fail with `ECONNREFUSED` to port 0 while the dashboard showed a healthy green status.
- **XSS in directory listings** — `build_directory_listing()` now HTML-entity-escapes all filenames before interpolating them into link text, and percent-encodes filenames in `href` attributes. Previously, a file named `"><script>alert(1)</script>` produced an executable XSS payload in any directory listing page.
- **HEAD requests sent a response body** — `HEAD` requests now send the correct headers (including `Content-Length` reflecting the full body size) but no body, as required by RFC 7231 §4.3.2. Previously, the full file was sent.
- **Slow-loris DoS** — `read_request()` is now wrapped in a 30-second timeout. Connections that don't deliver a complete request header in time receive a `408 Request Timeout`. Configurable via `request_timeout_secs`.
- **Unbounded connection spawning** — both the HTTP accept loop and the Tor stream loop now use a `tokio::sync::Semaphore` to cap concurrent connections (default: 256). Previously, unlimited concurrent connections could exhaust file descriptors and task stack memory.
- **Files loaded entirely into memory** — replaced `tokio::fs::read` (which loaded the entire file into a `Vec<u8>`) with `tokio::fs::File::open` + `tokio::io::copy`. Memory per connection is now bounded by the kernel socket buffer (~128–256 KB) regardless of file size.
- **`strip_timestamp` panic on non-ASCII log lines** — the old implementation used a byte index derived from `.bytes()` to slice a `&str`, which panicked when the index fell inside a multi-byte UTF-8 character. Now uses `splitn(3, ']')`, which is both panic-safe and handles Unicode correctly.
- **`TorStatus` not updated when onion service terminates** — when the onion service stream ends unexpectedly, the status is now set to `TorStatus::Failed("stream ended")` and the `.onion` address is cleared. Previously, the dashboard permanently showed a healthy green badge after the service had silently stopped.
- **Terminal not restored on panic or crash** — a `std::panic::set_hook` is registered at startup to call `console::cleanup()` (which issues `LeaveAlternateScreen`, `cursor::Show`, and `disable_raw_mode`) on all exit paths. The cleanup function is idempotent, so calling it from multiple paths is safe.

#### High — Reliability (Phase 2)

- **HTTP request reading done byte-by-byte** — `read_request()` previously issued up to 8,192 individual `read` syscalls per request. The stream is now wrapped in `tokio::io::BufReader` and headers are read line-by-line. Also correctly handles `\r\n\r\n` split across multiple TCP segments.
- **`scan_site` only scanned the top-level directory** — now performs a full breadth-first traversal using a work queue, counting files and sizes in all subdirectories. Unreadable directories are skipped with a warning instead of propagating an error.
- **`canonicalize()` called on every request** — the site root is now canonicalised once at startup and passed into each connection handler. Eliminates a `realpath()` syscall on every single request.
- **`open_browser` duplicated** — the function existed in two separate source files. Now lives in one place (`src/runtime/mod.rs`).
- **`auto_reload` config field was unimplemented** — removed entirely. It was present in the config struct and advertised in the default `settings.toml` but had no effect.
- **Keyboard input task failure was silent** — if the input task exits unexpectedly (causing `key_rx` to close), a warning is now logged ("Console input task exited — keyboard input disabled. Use Ctrl-C to quit."). Previously, this failure was completely invisible.
- **`TorStatus::Failed` carried an exit code that was never set** — replaced `TorStatus::Failed(Option<i32>)` with `TorStatus::Failed(String)`. The dashboard now shows `FAILED (reason) — see log for details` with a human-readable reason string.
- **Graceful shutdown used a fixed 300 ms sleep** — replaced with proper task completion signalling. In-flight HTTP connections are tracked in a `JoinSet` and given 5 seconds to finish. The Tor run loop watches the shutdown signal via `tokio::select!` and exits cleanly.
- **Log file not flushed on shutdown** — added `pub fn flush()` to the logging module. The shutdown sequence calls it explicitly after the connection drain, ensuring the final log entries (including the shutdown sentinel) reach disk.

#### Medium (Phase 3–5)

- **`data_dir()` recomputed on every key event** — now computed once at startup and passed as a parameter. Removes the hidden `current_exe()` call from the hot event loop.
- **Per-connection heap allocations for `site_root` and `index_file`** — both are now wrapped in `Arc<Path>` and `Arc<str>` before the accept loop. Each connection task gets a cheap reference-count increment instead of a full heap allocation.
- **Dashboard redrawn on every tick even when unchanged** — the render task now compares the new output against the previous one and skips writing to the terminal if they're identical. Eliminates unnecessary terminal writes on idle servers.
- **MIME lookup allocated a heap `String` per request** — replaced `ext.to_ascii_lowercase()` with `str::eq_ignore_ascii_case`. No allocation.
- **Log ring buffer lock held during `String` clone** — the log line is now cloned before acquiring the mutex. The lock is held only for the `push_back`, reducing contention from Arti's multi-threaded logging.
- **`tokio = { features = ["full"] }` compiled unused features** — replaced with an explicit feature list (`rt-multi-thread`, `net`, `io-util`, `fs`, `sync`, `time`, `macros`, `signal`). Reduces binary size and build time.
- **`sanitize_header_value` only stripped CR/LF** — now strips all C0 control characters (NUL, ESC, TAB, DEL), preventing header injection via crafted filenames or redirect targets.
- **`expose_dotfiles` checked on URL path instead of resolved path components** — the guard now inspects each path component after `canonicalize`, blocking escapes like `/normal/../.git/config`.
- **`render()` acquired the `AppState` lock twice per tick** — now acquires it once per tick, eliminating the TOCTOU race between two sequential acquisitions.
- **Stale "polling" message in dashboard** — Arti is event-driven, not polled. The message implying periodic polling has been removed.
- **`percent_decode` produced garbage for multi-byte UTF-8 sequences** — the old implementation decoded each `%XX` token as a standalone `char` cast from a `u8`. It now accumulates decoded bytes into a buffer and flushes via `String::from_utf8_lossy`, correctly reassembling multi-byte sequences. Null bytes (`%00`) are left as the literal string `%00`.
- **`deny.toml` missing five duplicate crate skip entries** — `foldhash`, `hashbrown`, `indexmap`, `redox_syscall`, and `schemars` were absent from `bans.skip` but present in the lock file. `cargo deny check` now passes cleanly.
- **`ctrlc` crate conflicted with Tokio's signal handling** — replaced with `tokio::signal::ctrl_c()` and `tokio::signal::unix::signal(SignalKind::interrupt())` integrated directly into `event_loop`. Eliminates the threading concerns between the two signal handling mechanisms.
- **`open_browser` silently swallowed spawn errors** — spawn errors are now logged at `warn` level.

---

### Changed

- **`Box<dyn Error>` replaced with typed `AppError` enum** — uses `thiserror`. Variants: `ConfigLoad`, `ConfigValidation`, `LogInit`, `ServerBind { port, source }`, `Tor`, `Io`, `Console`. Error messages now preserve structured context.
- **Single `write_headers` path** — all security headers (CSP, HSTS, `X-Content-Type-Options`, etc.) are emitted from one function. Redirect responses delegate here instead of duplicating the header list, eliminating the risk of the two diverging.
- **`audit.toml` consolidated into `deny.toml`** — advisory suppression is managed in one place with documented rationale. CI now runs `cargo deny check` as a required step.

---

### Removed

- **`auto_reload` config field** — was documented but never implemented. Removed to avoid confusion. The `[R]` key for manual site stat reload is unaffected.
- **`ctrlc` crate dependency** — replaced by `tokio::signal` (see above).
