# RustHost engine roadmap

Private alpha · 2027-01-01 · [engine snapshot d092cbe](https://github.com/csd113/RustHost/commit/d092cbeba623c816aaa59c2ac77426b941992147) · No release deadline

Start with **M1**, then close the distribution and Backup gaps in **M2–M3**. Numbers suggest an order. Each **Needs** line identifies actual prerequisites so independent work can proceed separately. This plan proposes work for review. The [platform decisions](architecture/application-and-plugin-platform.md#14-approved-decisions) govern scope, and the [operations reference](operations.md) describes current use.

Keep static hosting the offline default. An `app.toml` alone never activates an app. Use authenticated web admin for management and retain headless CLI support. The TUI stays a lightweight status display under [A14](architecture/application-and-plugin-platform.md#142-amendments). Preserve existing controls without requiring feature parity.

## What exists

| Status | Evidence and limits |
| --- | --- |
| Implemented in core | Static HTTP/HTTPS, manual TLS, explicit activation of **one** unpacked or packaged app, Wasmtime, SQLite, private files, sessions and jobs. Native plugin supervision, on-demand [component plugins](rhp-agent-guide.md), separate web admin, package review, update discovery, health checks and recovery are in place. See [runtime](https://github.com/csd113/RustHost/issues/58), [packages](https://github.com/csd113/RustHost/issues/64), [admin](https://github.com/csd113/RustHost/issues/39) and [updates](https://github.com/csd113/RustHost/issues/80). |
| Integrated | [Static HTML over Tor](https://github.com/csd113/RustHost/issues/68#issuecomment-8160248865), then [unpacked Image → Transcode → simultaneous jobs](https://github.com/csd113/RustHost/issues/62#issuecomment-8102257365), then [Media Workshop as an RHA](https://github.com/csd113/RustHost/issues/64#issuecomment-8102759480) have recorded checks. Keep this order for relevant rechecks. The onion proof needs no app or database. |
| Released separately | [Official releases](https://github.com/csd113/RustHost-Plugins/releases) include Arti 0.1.2, Image 0.1.0 and Transcode 0.1.0. Later [Image](https://github.com/csd113/RustHost-Plugins/issues/6#issuecomment-8159316253) and [Transcode](https://github.com/csd113/RustHost-Plugins/issues/4) checks used published packages. The [core release](https://github.com/csd113/RustHost/releases) is legacy v1.2.1. The engine remains private. |
| Integrated in development, unreleased | [Search](https://github.com/csd113/RustHost-Plugins/pull/29) and [Documents](https://github.com/csd113/RustHost-Plugins/issues/11) have local Playground evidence. [Backup & Restore](operations.md#backup--restore-in-web-administration) is available through the CLI and authenticated web administration as of [029d056](https://github.com/csd113/RustHost/commit/029d056f639593c4e4cf4c2e8ba12e6a326a3d36). [Backup #2](https://github.com/csd113/RustHost-Plugins/issues/2) remains open. |
| Applications available from source | [RustHost-Apps](https://github.com/csd113/RustHost-Apps#build-from-source) contains Notes, Media Workshop, Postboard and Playground. It has no published releases. [RustChan](https://github.com/csd113/RustHost-Apps/blob/main/docs/roadmap/rustchan.md) is planned. |
| Remaining distribution checks | [Arti 0.1.2](https://github.com/csd113/RustHost-Plugins/issues/9#issuecomment-8161297276) served a static site over Tor after managed installation on Windows and Intel macOS. Linux x86-64 passed with a verified offline import. Managed discovery there returned HTTP 403 and remains unverified. Linux ARM64 live evidence used a test build. Media cross-version updates have fixture evidence only. Published binaries do not establish every native workflow. |
| Planned | The additional capabilities below remain proposals unless identified above. A closed issue, scaffold or version in a manifest alone establishes neither integration nor release. |

## Current priorities

### M1 · Simplify the engine and keep tests focused

**Needs** the completed [reorganization](https://github.com/csd113/RustHost/issues/61) and [audit](https://github.com/csd113/RustHost/issues/69). **Reuse** the [shared management service](../src/management/), [integration tests](../src/tests/plugins/) and [private tests](../src/tests/unit/).

**Status** — The engine now has eight library subsystems and a binary-owned CLI. The refactor and [dependency updates](architecture/application-and-plugin-platform.md#142-amendments) passed 176 standard tests and 28 tests with local Wasm guests on macOS ARM64.

**Scope** — Trace one change through web and CLI, starting with [plugin installation](../src/plugins/installation/install.rs) and [app activation](../src/app/lifecycle/activate.rs). Consolidate duplicated decisions only where found. Keep core tests under `src/tests/`, guest fixtures under `tests/fixtures/` and crate and plugin tests in their own `tests/` directories, grouped by subsystem.

**Accept when** both clients reach the same checks and recovery path, a clean offline static start still works, and affected checks plus [workspace validation](../CONTRIBUTING.md#validate-changes) pass. Extend a test only for a distinct failure the suite misses.

**Avoid** another tree migration, file-size targets, new abstractions without a caller, legacy imports and migrations between private builds.

### M2 · Verify distribution and independent updates

**Needs** the existing manager and [RHA discovery](https://github.com/csd113/RustHost/issues/77). **Reuse** [sources](../src/plugins/installation/sources.rs), [GitHub checks](../src/plugins/installation/github.rs), [HTTPS downloads](../src/plugins/installation/fetch.rs), [RHA updates](../src/app/lifecycle/updates.rs) and the shared package reader. Both official and custom HTTPS paths already exist.

**Scope** — Close evidence gaps in the existing check → download → review → approve flow.

- Official plugins follow [A12](architecture/application-and-plugin-platform.md#142-amendments). Publication verifies attestations. Installation checks the pinned GitHub repository, immutable release, publisher, asset, size and SHA-256. Older references to required official signing keys predate A12.
- Custom plugin sources hosted on GitHub or another HTTPS server require matching catalogue and package signatures. Confirm each new full key per source, retain revocations and recheck trust at activation. Require explicit approval for unsigned offline plugins.
- For [RHA catalogues](rha-agent-guide.md#optional-release-catalogue), preserve approved source, ID, publisher and compatibility. A checksum verifies bytes. Only a valid trusted signature authenticates a signing publisher.

**Accept when** Linux x86-64 completes managed discovery and official installation, a signed custom update succeeds, and an unapproved key, bad digest or incompatible target stops activation. Exercise an RHA update from its approved source. Verify [app rollback](https://github.com/csd113/RustHost/issues/78) and [plugin recovery](https://github.com/csd113/RustHost/issues/79) preserve state and admin access. Use fixtures until a real successor exists and label that evidence separately.

**Avoid** silent checks, installs, publisher changes, implicit downgrades, a second updater or publishing a version just to test.

### M3 · Verify local Backup in web administration

**Needs** the existing operator SDK and [Backup #2](https://github.com/csd113/RustHost-Plugins/issues/2). **Reuse** [coordination and recovery](../src/plugins/integrations/backup.rs), [stopped-server rules](operations.md#persistence-and-backup), admin progress and CLI.

**Status** — In web administration, restore, recovery and backup creation with onion identity [pause hosting](operations.md#downtime-and-recovery) while the admin listener, session and instance lock stay active. The CLI requires a stopped server for these operations.

**Scope** — Sign in, create a backup, find it in the list, inspect and verify it, then preview and approve a restore. Check the guidance on downtime, unavailable capabilities and operations that require a stopped server.

**Still to verify** — Run the authenticated workflow on Windows and Linux ARM64. Check a live onion endpoint and restoration of the onion identity. Force the `rolled-back` and `completed` recovery outcomes independently in the browser.

**Accept when** a static site and a disposable app with SQLite and uploads restore consistently after restart. An interrupted exchange recovers or stays closed with a clear remedy. Archives remain private and normal app update recovery works without Backup.

**Avoid** live database replacement, guest access, archive code in core and cloud destinations here. **Connor decides** how a web-approved restore proceeds once the server stops.

### M4 · Run independent instances and demonstrate parallel work

**Needs** the existing single-app engine and real workloads. **Reuse** [instance locking](../src/platform/storage/instance_lock.rs), [listener plans](../src/server/plan.rs), per-root control endpoints, [two-instance session coverage](../src/tests/plugins/admin.rs), [Tokio workers](../src/main.rs) and [plugin budgets](architecture/application-and-plugin-platform.md#113-budgets).

**Scope** — Run two processes with distinct `--data-dir` roots. Check public, TLS, redirect and admin ports, writable paths, logs, plugin state and onion identities. Size per-instance budgets against shared CPU, memory and disk capacity. Report conflicts and effective ports. Preserve configured HTTP fallback and independent admin bind retries.

**Accept when** each instance serves, updates and stops independently. A reused root is refused, occupied ports give actionable results and neither instance controls the other.

For threading, [the M2 Pro trial](https://github.com/csd113/RustHost/issues/62#issuecomment-8102257365) reached 237% combined CPU and showed fewer threads at lower worker limits. That demonstrates parallel plugin work. To establish **engine** multithreading, sample one process under overlapping CPU-bound handler requests and show distinct worker threads doing simultaneous work. Separately sample plugin processes, reduce a worker/job limit and check queuing, cancellation and site/admin responsiveness. Record hardware, build, settings, active threads, CPU and results for one short run.

**Avoid** inferring parallel execution from async tasks, process count or a thread pool alone. No machine-wide coordinator or benchmark suite.

### M5 · Give each RHA a private operator page

**Needs** a concrete app action and [authenticated administration](operations.md#administration-page). **Reuse** the [admin router](../src/admin/router.rs), session and origin checks, app grants, settings and [WIT contract](../wit/app.wit).

**Scope** — Start with one app-owned operation such as reviewing a reported post. The host authenticates the operator and binds the action to the selected installation. The app owns permissions within its domain, validation and business logic. Keep visitor sessions separate.

**Accept when** an authorized action affects only that app. Signed-out, stale, wrong-app and cross-origin requests fail. Public HTTP/HTTPS and onion routes never serve these controls. A broken app cannot block core login or recovery.

**Avoid** exposing admin credentials to guests, running arbitrary guest scripts in the admin origin or adding TUI menus. **Connor decides** the smallest private action and presentation contract, permission delegation and any WIT changes.

## Build against real applications

### M6 · Make onion status and transfer rules explicit

**Needs** working Arti ingress and explicit instance selection for rotation. **Reuse** [Tor status](../src/plugins/integrations/tor.rs), [private ingress](architecture/application-and-plugin-platform.md#95-streams) and [Arti-owned identity](operations.md#tor-hosting).

**Scope** — Generate a QR code locally in web admin for the published onion URL. Show publication state separately from reachability. Require fresh confirmation after warning that rotation breaks existing links. Arti manages the identity. Let an operator restrict an app's uploads, downloads or both to Tor. Check trusted ingress before reading a protected body or serving bytes, including alternate routes and range requests.

**Accept when** the QR scans to the correct site and disappears when stale. Restart and update preserve the address. A confirmed rotation publishes the replacement, and failure leaves a recoverable identity. Protected transfers work over Tor and fail directly even with forged headers or Arti down. Unrestricted pages still work.

**Avoid** remote QR services, automatic rotation, identity deletion as a shortcut or leaking visitor transport details to apps. **Connor decides** the status fields core may interpret (P1), rotation recovery and old-key retention, transfer scope, defaults and exceptions, including loopback.

### M7 · Offer Tor transport for discovery and updates

**Needs** M2 and an approved outbound capability. [Arti hosting](https://github.com/csd113/RustHost-Plugins/issues/9) currently provides inbound traffic only. **Reuse** the existing HTTPS checks, package verification, staging and review.

**Scope** — Route operator-selected plugin and RHA catalogue, metadata, dependency and package requests through Tor, including name resolution and redirects. Keep local import available for bootstrap. Distinguish installed-app update discovery from a possible future new-app directory.

**Accept when** the same approved source yields the same verified candidate through either transport. With direct networking blocked, Tor succeeds. With Tor unavailable, a Tor-only request fails clearly without direct DNS, retry or fallback. Skipping setup stays offline.

**Avoid** a general guest proxy, embedded Arti, weaker HTTPS rules or a marketplace. **Connor decides** provider, per-source or instance selection, initial setup and whether discovery extends beyond known sources.

### M8 · Exercise RustHost-Apps and RustChan end to end

**Needs** M2 for distribution, M5 for operator actions and M6 only for restricted transfers. **Reuse** the [author guide](rha-agent-guide.md), [Notes and Postboard fixtures](../tests/fixtures/), [Playground](https://github.com/csd113/RustHost-Apps/blob/main/playground/README.md) and [RustChan](https://github.com/csd113/RustChan) workflows.

**Scope** — Start with a small installable RHA from RustHost-Apps, such as [Notes](https://github.com/csd113/RustHost-Apps/blob/main/notes/README.md) with SQLite and private uploads. Then exercise one RustChan workflow from board and thread creation through media reply, report and private moderation. Run each in its own instance. Feed only demonstrated generic gaps back to core.

**Accept when** both apps install cleanly, retain data through update and recovery, and handle missing optional versus required providers correctly. Verify private moderation and public media independently. Check [video frame extraction](https://github.com/csd113/RustHost-Plugins/issues/22) against the actual provider package before relying on it.

**Avoid** cloning the standalone server, importing legacy data or identities, moving boards or moderation into core, or creating more public demos. **Connor decides** repository ownership, first app, RustChan scope and distribution.

### M9 · Complete the official plugin integrations

**Needs** M2 and a real operator or app use case per plugin. Work can proceed alongside M3–M8. **Reuse** [RustHost-Plugins](https://github.com/csd113/RustHost-Plugins), the [SDK](../crates/rusthost-plugin/README.md), Playground for guest operations and authenticated web admin for operator features.

**Scope** — Finish Backup verification first. Coordinate [Security](https://github.com/csd113/RustHost-Plugins/issues/5) and [Email](https://github.com/csd113/RustHost-Plugins/issues/7) with app needs. Exercise [ACME](https://github.com/csd113/RustHost-Plugins/issues/1) against HTTPS, [Dashboard](https://github.com/csd113/RustHost-Plugins/issues/3) against shared status and [RustWave](https://github.com/csd113/RustHost-Plugins/issues/8) against its transport once approved. Treat these five as pending. Track Search and Documents publication separately.

**Accept when** each planned provider has an actual successful operation, bounded failure, disable/recovery and independent update evidence. Record tested revision, target, grants, operator controls and published assets separately. Keep the TUI lightweight and preserve useful existing controls and headless CLI.

**Avoid** plugin dependencies in core, mandatory plugins for static sites or duplicated TUI acceptance work. **Connor decides** any new capability contracts and each publication.

## Later work

### M10 · Optional macOS and Windows QuickStart

**Needs** stable [setup](../SETUP.md), M2 and M4. **Reuse** the existing binary, configuration validation, diagnostics and admin URL.

**Scope** — Offer a small launcher to choose a data folder, resolve port conflicts, start or reopen an instance and reach authenticated setup.

**Accept when** a fresh user on each OS can serve a page, skip network access, opt into Arti separately and reopen the correct instance without losing settings.

**Avoid** a second management interface, bundled providers or a required desktop dependency. **Connor decides** packaging and relationship to Dashboard.

### M11 · Host isolated RHAs in one engine

**Needs** M4, M5 and two proven M8 apps. Multiple apps are excluded from the first release under [§14.1](architecture/application-and-plugin-platform.md#141-original-decisions). **Reuse** [request routing](../src/server/handler/routes.rs), app data and activation, grants and the [scheduler](../src/plugins/jobs/scheduler.rs), which currently rotates plugins with one app budget.

**Scope** — Select one app by validated subdomain first. Add path mounts only with an approved same-origin trust model. Reject ambiguous mappings. Isolate files, databases, settings, secrets, sessions, jobs, grants, Tor policies, admin actions and rollback per installation. Give each app a fair turn at a shared provider within app, plugin and instance limits.

**Accept when** two apps can use identical internal paths without misrouting. Keep app A submitting long jobs while B submits a small job to the same plugin. B must be admitted and finish within the agreed fairness bound without exceeding queue or worker limits. Verify cancellation frees capacity, neither app can read the other's results and updating or recovering either leaves the other usable.

**Avoid** treating path prefixes as browser security boundaries, promising isolation from hostile native code or adding distributed scheduling. **Connor decides** timing, domain/TLS ownership, path trust, identity rules and fairness targets.

### M12 · Long-term options, assessed independently

| Purpose and scope | Needs and reuse | Acceptance | Avoid |
| --- | --- | --- | --- |
| Optional cloud backup destinations | M3, [Backup](https://github.com/csd113/RustHost-Plugins/issues/2) and a reviewed [storage provider](https://github.com/csd113/RustHost-Plugins/issues/12) | Explicitly export a verified encrypted archive, retrieve and restore it cleanly. Failed transfer preserves the local copy and never reports success. | Mandatory accounts, default uploads or cloud SDKs in core |
| Real-time applications | Existing runtime and [checkpoint 8](architecture/application-and-plugin-platform.md#checkpoint-8-real-time-applications) | Demonstrate bounded streaming, SSE and WebSockets across supported ingress with slow clients and disconnects. | Requiring these for basic apps |
| [Portable component plugins](https://github.com/csd113/RustHost/issues/82) | The alpha supports a dedicated [plugin WIT](rhp-agent-guide.md), Wasmtime and existing broker grants. A local [General](https://github.com/csd113/RustHost-Plugins/issues/25) adapter passed an Apple Silicon trial. | Complete the General provider and run the same archive on Windows and Linux. | Replacing native plugins or reusing the RHA interface as a plugin ABI |

**Connor decides** priority and scope for each, including destination trust, encryption and retention, real-time limits and any portable package contract.

## Decisions and release readiness

- Keep the [pending questions](architecture/application-and-plugin-platform.md#143-edits-after-the-approval) open until decided. Record approved policy changes with dates in §14. Any owned version, schema, format or protocol number change requires Connor's explicit approval.
- Before an engine release, complete and verify all planned integrations and official plugins. Reconcile the evidence above with actual supported targets. Finish the [beginner guide and Wiki](https://github.com/csd113/RustHost/issues/65) against stable workflows. Release timing, tags and publication require separate authorization.
