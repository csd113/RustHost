# Application and plugin platform specification

> **Status: approved design. Checkpoint 1 ([#62](https://github.com/csd113/RustHost/issues/62)), the core part of checkpoint 2 ([#68](https://github.com/csd113/RustHost/issues/68)), checkpoint 3 ([#58](https://github.com/csd113/RustHost/issues/58)), the administration page ([#39](https://github.com/csd113/RustHost/issues/39)) and the application packages of checkpoint 7 ([#64](https://github.com/csd113/RustHost/issues/64)) are implemented**: plugins and their packages, applications as a package or an unpacked folder, the management of both from the command line, the terminal console and the browser, and Tor hosting through the Arti plugin. The [Media Workshop integration checks](https://github.com/csd113/RustHost-Apps/blob/main/media-workshop/README.md) document the reference applications of checkpoints 4–7. Development integration used unsigned native packages. Official publication remains separate. Connor approved this specification for the engine alpha on 2026-12-24 as the outcome of [RustHost #66](https://github.com/csd113/RustHost/issues/66). The decisions, and what was amended or added since, are listed in [section 14](#14-approved-decisions).

This document defines how RustHost packages and runs web applications (`.rha`), how it manages native and [portable plugins](https://github.com/csd113/RustHost/issues/82) (`.rhp`), and the one contract that connects them. It covers [#58](https://github.com/csd113/RustHost/issues/58) (runtime), [#62](https://github.com/csd113/RustHost/issues/62) (plugins), [#64](https://github.com/csd113/RustHost/issues/64) (application packages), [#39](https://github.com/csd113/RustHost/issues/39) (administration) and [#68](https://github.com/csd113/RustHost/issues/68) (Arti).

**Must**, **must not** and **may** are requirements. Examples are illustrative, but field names, paths and message shapes in them are the contract. Values marked *provisional* are alpha defaults to be tuned at the checkpoints in [section 12](#12-implementation-checkpoints); they are not part of the public contract. Text that was added after the approval is not approved because it stands here: [14.3](#143-edits-after-the-approval) lists it.

**Contents**

1. [Overview](#1-overview)
2. [Technology choices](#2-technology-choices)
3. [Data directory and ownership](#3-data-directory-and-ownership)
4. [Package container](#4-package-container-rha-and-rhp)
5. [Applications](#5-applications)
6. [Application runtime](#6-application-runtime)
7. [Application lifecycle](#7-application-lifecycle)
8. [Plugins](#8-plugins)
9. [Plugin protocol](#9-plugin-protocol)
10. [Catalogues, trust and dependencies](#10-catalogues-trust-and-dependencies)
11. [Management, budgets and monitoring](#11-management-budgets-and-monitoring)
12. [Implementation checkpoints](#12-implementation-checkpoints)
13. [Validation checklist and fixtures](#13-validation-checklist-and-fixtures)
14. [Approved decisions](#14-approved-decisions)

---

## 1. Overview

### 1.1 What runs how

| Website | Needs `.rha`? | Needs |
| --- | --- | --- |
| Static HTML, CSS, JS, images, downloads, browser-only WebAssembly/WebGPU games | No | Files in `site/`. No manifest, plugin, database or setting. This is the default |
| Dynamic site with server-side handlers and a database | No | An unpacked application folder with `app.toml`, which the operator activates by approving it. The file alone changes nothing; see 7.1 |
| Dynamic site that uses optional features such as image conversion | No | The same, plus the installed and enabled plugin |
| Any of the above, distributed as one file | Yes | The same folder, packed as `.rha` |

`.rha` is a distribution container, not a second runtime. The manifest decides what an application can do; the file extension does not. Whether an application runs at all is a decision of the operator, never of the files. Browser JavaScript and WebAssembly are ordinary public files. They reach the database or a plugin only through routes the application defines.

### 1.2 Parts

```text
 browser ──HTTP/HTTPS──►┌───────────────────────── RustHost core ─────────────────────────┐
                        │ router ─► public files                                          │
 Tor ─► rusthost-arti ─►│        └► WASM application ─► host API ─► SQLite, files,        │
       (site ingress)   │                                  │        sessions, tasks        │
                        │                                  ▼                               │
 operator ─► CLI/TUI ──►│ management service ─────►  capability broker + job queue        │
           ─► admin web │ (install, approve, …)            │                               │
                        └──────────────────────────────────┼──────────────────────────────┘
                                          framed JSON over stdin/stdout
                                          job files · private local streams
                                                           ▼
                                      plugin processes (image, transcode, arti, …)
```

Four rules hold everywhere:

1. **One broker.** Applications, plugins and operators all invoke plugin operations through the same broker. It checks the caller's approval, validates arguments against the declared schema, applies budgets and routes the call. Core contains no code for a specific operation.
2. **One implementation per concern.** Packaging, validation, installation and job supervision each exist once. The CLI, TUI and web administration call the same functions.
3. **Administration never depends on an application or a plugin.**
4. **One active application per instance.** Several websites mean several RustHost processes with separate data directories and ports.

### 1.3 Capability matrix

| Need | Static site | Application, no plugins | With plugins |
| --- | --- | --- | --- |
| Files, redirects, SPA routing, HTTPS | Yes | Yes | Yes |
| Browser WASM, WebGPU | Yes | Yes | Yes |
| Server routes, forms, uploads, JSON | No | Yes | Yes |
| SQLite, stored files, sessions, scheduled tasks | No | Yes | Yes |
| Tor onion hosting | With `rusthost-arti` | With `rusthost-arti` | Yes |
| Image or video conversion, email, search | No | No | Yes |
| Native code, shell commands, host file paths, raw sockets | No | Never available to applications | Only inside a native plugin the operator trusts |
| Server-side GPU | No | No | Only if a plugin provides it |
| WebSockets, server-sent events, streaming generated responses | No | Planned after the basic runtime ([checkpoint 8](#checkpoint-8-real-time-applications)). Not available yet; poll until then | Same |

### 1.4 Versions, schemas and migrations

First versions, assigned once:

| Contract | Version |
| --- | --- |
| `.rha` and `.rhp` container and manifests | `format = 1` |
| Catalogue | `format = 1` |
| Plugin protocol | 1 |
| Application host API | 1.0 |

- **During the private alpha these are revised in place.** Changing a field, message or table does not change a number.
- **Only Connor authorizes a version change.** This covers the versions of core, its crates and the official plugins, and every RustHost-owned format, manifest, database and protocol number. Third-party authors number their own applications and plugins. No tool, workflow or test may raise one by itself. The compatibility rules in this document describe what a number means after the first public release; they do not authorize raising it.
- **Unpublished revisions are not supported.** Data or packages made with an earlier alpha revision are refused, not converted. RustHost does not delete them. There are no migration steps between unpublished revisions. If core finds its own tables in a layout it does not expect, it reports that, leaves the file unchanged and does not start the application.

The word "migration" covers three different things:

| | Status |
| --- | --- |
| **Application-owned migrations.** SQL files that an application's author ships to change that application's own tables between its released versions | A supported product feature; see 7.4 |
| **RustHost-owned schemas.** The reserved `_rusthost_` tables and core's own files | One baseline, revised in place. No migration code before the first public engine release. Later steps go in `databasemigration.rs`, with approval |
| **Legacy RustHost 1.x.** Its settings, data, Tor identity and formats | Never read, converted or imported. No compatibility layer |

---

## 2. Technology choices

The initial versions were checked on 2026-12-24. The Cargo dependencies were updated on 2027-01-01 (A15–A18). Exact pins are chosen when each checkpoint adds the dependency.

| Concern | Recommendation | Why |
| --- | --- | --- |
| WASM engine | **Wasmtime**, latest stable release (A15) | See 2.1 |
| Application ABI | **WebAssembly Component Model**, with a RustHost-owned WIT package | Typed, language-neutral, no hand-written pointer ABI |
| Handler target for Rust authors | `wasm32-wasip2` | Stock `cargo build` emits a component; no extra packaging tool |
| Container | ZIP. One strict reader and deterministic writer in `rusthost-package`, shared by the engine and `rusthost-pack`. The `zip` crate remains a test dependency only (A11) | Standard; opens in ordinary ZIP tools. Both builders follow the same strict subset in 4.1 without adding a runtime ZIP dependency |
| Hashing | SHA-256, via the `ring` already used by core | No new dependency |
| Signatures | **minisign**, Ed25519 prehashed; `minisign-verify` in core | Documented format, standard signing tool, small verifier with no dependencies. Core never signs |
| Plugin control channel | Length-prefixed JSON over the child's stdin and stdout | Portable, private, closes when either side dies |
| Plugin data | Job directories; Unix sockets or Windows named pipes for streams | Both are safe APIs in Tokio's existing `net` feature |
| Process trees | `process-wrap` (process groups, Windows job objects) | Core forbids `unsafe`; `std` cannot stop a tree |
| SQLite | `rusqlite`, bundled | One private database, no service |
| Schemas | A fixed subset of JSON Schema 2020-12 with one small in-core validator | Standard to read; the full `jsonschema` crate is more than this needs |
| Catalogue downloads | Hyper’s client feature with `tokio-rustls` and `rustls-native-certs`. The server and client both select AWS-LC (A16) | Avoids a second HTTP and TLS stack |
| Password hashing | `argon2` (Argon2id) | Used by application accounts and the administrator |
| Resource sampling | `sysinfo`, minimal features | Safe, cross-platform, optional at run time |

### 2.1 Why Wasmtime

| | Wasmtime | Wasmi 2.x |
| --- | --- | --- |
| Isolation | Sandboxed memory, no ambient host access, component model Tier 1 | Sandboxed; interpreter only |
| Typed ABI | Component model and WIT built in | No component support documented, so RustHost would own and maintain a custom ABI in every guest language |
| Async host calls | Built in; a waiting guest does not hold a Tokio worker | Resumable calls; RustHost would build the async bridge |
| Stopping runaway code | Epoch interruption, fuel, memory limiter | Fuel, memory limiter |
| RustHost targets | x86-64 Linux, macOS and Windows are Tier 1. ARM64 Linux and macOS are Tier 2, missing only continuous fuzzing | Portable Rust |
| Footprint | Larger. Compiles on the host, so the Cranelift compiler is linked in | Much smaller |
| Speed | Native code | Interpreted; slow for template rendering or computation |
| Maintenance | RustHost follows the latest stable release (A15) | Regular releases |

Wasmtime costs binary size and saves RustHost from inventing and maintaining an ABI. That trade is right for a contract meant to outlive one guest language. Follow the latest stable release (A15).

The [checkpoint 3](#checkpoint-3-dynamic-runtime) measurements that Connor accepted in A6 were for Wasmtime 48.0.12 on an Apple Silicon Mac. With the engine the release binary grew from 7.9 to 16.6 MiB, a linked but unused engine cost 0.2 MiB of memory, and a small handler took about 0.05 ms per request. The Raspberry Pi was not measured.

Constraints that follow from this repository's rules:

- **Precompiled code.** `Component::deserialize` is an `unsafe fn`, so core cannot load its own precompiled files. Use Wasmtime's built-in compilation cache (`Config::cache`), pointed at `runtime/app/cache/`. Packages always contain portable WASM, never native code.
- **Generated bindings.** Wasmtime's `bindgen!` macro passes the lint, so core uses it for the typed interface. Had it tripped `unsafe_code = "forbid"`, the dynamic API (`func_new_async` with `Val`) would have been the way, which needs no generated code. The lint must not be relaxed.
- **Features.** Disable default features. Enable only the runtime, Cranelift, component model, async, cache, `std` and `pooling-allocator`.
- **Allocation.** A static site starts no engine. Package validation allocates on demand. At activation, each dynamic application gets its own pool sized for `max_concurrent_requests` plus `max_active_jobs` if it declares tasks. Each call still gets a fresh store and instance. The pool reserves `handler_memory` per slot plus guards, tables and stacks. When the configured limits or component layout do not fit the pool, or the reservation fails, the application uses on-demand allocation. Both paths enforce the same admission limits, memory accounting and deadlines.
- **Licence.** Wasmtime is `Apache-2.0 WITH LLVM-exception`. That exact expression is approved for `deny.toml`. Its approval implies no other licence. A18 separately allows `MPL-2.0` for the cache dependency `option-ext` at exactly 0.2.0.

### 2.2 WASI

`wasm32-wasip2` programs import parts of WASI even when they do nothing with them. RustHost provides an inert set and refuses the rest:

| WASI interface | Provided as |
| --- | --- |
| Clocks, random | Real values |
| Standard output and error | Lines in the application log, rate-limited and size-limited |
| Environment, arguments, standard input | Empty |
| Filesystem | Present, with no directories. Every open fails |
| Exit | Ends the call with an error |
| `wasi:io` streams, polling and errors | Only what the entries above need (A9) |
| Terminal queries | Always "not a terminal" (A9) |
| Sockets, HTTP, anything else | Not linked. The validator rejects the module and names the import |

All real functionality comes from the RustHost host API, never from WASI.

---

## 3. Data directory and ownership

```text
rusthost-data/
  settings.toml                    operator; instance settings
  site/                            the single active deployment
    index.html …                     ordinary static site, or:
    app.toml, public/, handlers/, …  unpacked application, once activated
  app-data/
    <app-id>/                      private; survives updates and removal
      owner.toml                     app ID, publisher key, last app version
      database.sqlite                application tables plus reserved _rusthost_ tables
      files/                         uploads and job results
      settings.toml                  operator's limits and app settings
      secrets.toml                   operator-supplied app secrets
  plugins/
    <plugin-id>/
      package/                       replaceable, exactly as in the .rhp
      package.previous/              last working version, kept for rollback
      package.older/                 only during an update; see 10.4
      install.toml                   version, source, publisher key, digest, enabled, approvals
      settings.toml                  operator's limits and plugin settings
      secrets.toml                   operator-supplied plugin secrets
      state/                         the plugin's own data, keys and identity
      state.before/                  only during a downgrade; see 10.4
  runtime/                         RustHost's own; safe to inspect, not to edit
    instance.lock
    control/                         operator control socket
    admin/                           administrator password hash; uploads/, emptied at startup
    app/                             activation state, staging, rollback, cache
    plugins/                         staged packages, cached catalogues, trusted sources and keys
    jobs/<job-id>/                   in/ out/ work/; emptied at startup
    logs/  tls/
```

Rules:

- Everything outside the served part of `site/` is private. It is owner-only (`0700` directories, `0600` files, or the equivalent Windows ACL through the existing `restrict_to_owner`).
- `site/` means the configured `[site] directory`; `site` is the default. It is served whole as a static site unless the operator activated an application. RustHost reads the mode from its own record in `runtime/app/` and never infers it from files: an `app.toml` that happens to be in `site/` is an ordinary file.
- Once activation was requested, only approved files below `site/public/` are served, until the operator returns to static hosting. An invalid manifest, unsafe content, a missing required capability or a damaged record gives every site request `503`, with a diagnostic in the console. RustHost never falls back to static serving, which would publish handlers, migrations and private assets.
- A `.rha` file directly in the root of `site/` is never served. Deeper ones are ordinary downloads.
- Secrets never enter packages, catalogues, logs, exports or reports.
- `runtime/instance.lock` is held while an instance runs, so two processes cannot share a data directory.
- Staging and `site/` must be on one filesystem, because activation uses renames. Installation checks this first and refuses with an explanation.

---

## 4. Package container (`.rha` and `.rhp`)

Both formats are the same container with a different manifest name.

### 4.1 Archive rules

| Rule | Requirement |
| --- | --- |
| Format | Single-part ZIP, stored or deflate entries. No encryption, ZIP64, comments, extra fields, prefix or trailing data |
| Entries | Regular files only. No directories, links or devices. Folders are implied |
| Paths | Relative, `/`-separated, printable ASCII. No empty, `.` or `..` segment, no `\`, `:`, `*`, `?`, `"`, `<`, `>` or `\|`, no trailing dot or space, no Windows device name. At most 240 bytes and 32 levels |
| Dotfiles | Rejected, except `public/.well-known/` |
| Uniqueness | No duplicates, compared without letter case. No path may be both a file and a folder |
| Consistency | Local and central headers must agree. Actual sizes and CRCs must match the headers |
| Permissions | Ignored. RustHost sets them |

ASCII-only paths avoid Unicode normalisation differences between filesystems. The rule applies to packages, not to ordinary static sites, and can be relaxed later without breaking old packages.

Extraction is streaming and counted against limits as bytes are produced, never from declared sizes. Entries go into a new private staging folder, never over an existing one.

| Limit | Provisional default | Type |
| --- | --- | --- |
| Compressed size | `.rha` 512 MiB, `.rhp` 1 GiB | Operator-configurable |
| Expanded size | 2 GiB | Operator-configurable |
| Files | 20,000 | Operator-configurable |
| Expansion ratio per file | 200:1, above the first 1 MiB | Operator-configurable |
| Manifest or schema file | 1 MiB | Fixed |
| Path length and depth, one 4 GiB archive | As above | Fixed by the format |

### 4.2 Integrity and signature

Every package contains `package.sums`: one line per other entry, sorted by path in byte order, in the format `sha256sum -c` accepts.

```text
3b1f…  app.toml
9ac0…  handlers/app.wasm
77de…  public/index.html
```

- Every entry except `package.sums` and `package.sums.minisig` must be listed exactly once. Every listed file must exist and match.
- The **package digest** is the SHA-256 of `package.sums`. It identifies content independently of ZIP compression. Approvals and the deployment record refer to it.
- `package.sums.minisig` is optional. It is a minisign signature over the exact bytes of `package.sums`. Because that file covers the manifest and every other file, it signs the whole package.
- Only prehashed Ed25519 signatures are accepted.
- An invalid signature is always an error. It is never treated as "unsigned".

A hash shows the content is intact. Publisher identity comes from a verified signature or, for a managed official plugin, the immutable GitHub release described in section 10.6. The interface must keep those statements separate.

### 4.3 Reproducible output

The builder writes entries sorted by path, with the timestamp 1980-01-01 00:00, fixed compression settings and no extra fields. The same input and builder version give identical bytes. The package digest is stable across builder versions.

### 4.4 Common manifest rules

- UTF-8 TOML. Unknown keys, wrong types and duplicate identifiers are errors that name the key and the accepted form.
- `format = 1` is the container and manifest version. A host refuses a format it does not know.
- IDs are lowercase `a-z`, `0-9` and single hyphens, 3–64 characters, starting with a letter. `rusthost` and Windows device names are reserved.
- Versions are Semantic Versioning. Ranges use Cargo syntax, such as `^1.2`.
- Sizes and durations are strings with units: `"512 MiB"`, `"15 min"`.
- An ID, never a file name or display name, establishes identity.

---

## 5. Applications

### 5.1 Layout

```text
app.toml                 required
package.sums             required in .rha, absent when unpacked by hand
package.sums.minisig     optional
README.md  LICENSE       recommended
public/                  the only browser-visible folder
handlers/app.wasm        server module (dynamic applications)
migrations/0001_init.sql database migrations, numbered without gaps
assets/                  private read-only files for handlers
schemas/settings.json    optional operator settings
```

Any other root entry is an error. Native executables (ELF, PE or Mach-O, detected by content) are rejected anywhere in a `.rha`. An unpackaged static site may still offer executables as downloads.

### 5.2 Manifest

A static application, here a browser game, needs four lines:

```toml
format = 1
id = "orbit-game"
name = "Orbit"
version = "1.0.0"
```

A dynamic application:

```toml
format = 1
id = "media-studio"
name = "Media Studio"
version = "0.1.0"
description = "Convert images and videos and keep a history"
license = "MIT"
homepage = "https://example.org/media-studio"
settings = "schemas/settings.json"

[runtime]
type = "wasm"                 # "javascript" is reserved; see 6.7
api = "1.0"                   # host API version it was built against
module = "handlers/app.wasm"

[public]                      # optional; these are the defaults
index = "index.html"
not_found = "404.html"        # default: none
spa = false

[[routes]]
name = "upload"
path = "/api/uploads"
methods = ["POST"]
max_body = "512 MiB"

[[routes]]
name = "job"
path = "/api/jobs/{id}"
methods = ["GET", "DELETE"]

[database]
provider = "sqlite"
schema = 1                    # equals the highest migration number

[[tasks]]
name = "record-conversion"    # started by the app

[[tasks]]
name = "purge-expired"
every = "1 h"                 # scheduled

[[capabilities]]
name = "files"
required = true
reason = "Store uploads and converted media"

[[plugins]]
id = "rusthost-image"
version = "^0.1"
operations = ["rusthost-image.convert"]
required = true
reason = "Convert images to WebP"

[[plugins]]
id = "rusthost-transcode"
version = "^0.1"
operations = ["rusthost-transcode.video"]
required = false
reason = "Convert videos to WebM"
```

| Field | Rule |
| --- | --- |
| `format`, `id`, `name`, `version` | Required |
| `[runtime]` | Required if there are routes, tasks, a database or a readiness selector. Without it the application is static |
| `update_source` | Optional top-level field. The [current parser](../../crates/rusthost-package/src/manifest/app.rs) accepts `owner/repo` or an HTTPS `catalogue.json` URL without credentials, query or fragment. The [operator requests a check](../rha-agent-guide.md#optional-release-catalogue) for an installed package. |
| `readiness` | Optional top-level handler selector. With a runtime, the [startup check](../rha-agent-guide.md#application-startup-check) calls it privately using method `CHECK` and requires a 2xx response. It creates no public route. |
| `routes[].path` | Literal segments, `{name}` for one nonempty segment, or a final `{name...}` for one or more nonempty segments. A literal beats a parameter. Two routes that can match the same path and method equally well are an error. `/health` and `/ready` are reserved |
| `routes[].max_body` | A request, capped by the operator's limit. Default 1 MiB |
| `routes[].cross_origin` | Default `false`; see 6.5 |
| `capabilities[].name` | One of the host capabilities in 5.3. `[database]` and `[[tasks]]` imply their own |
| `plugins[].publisher` | Optional minisign public key. If absent, the operator chooses the publisher in the preview and approval pins it; see 10.5 |
| `plugins[].operations` | Exact operation IDs, each starting with `id` |
| `required` | Required for every capability and plugin entry. `false` means the application must handle its absence |

### 5.3 Host capabilities

| Capability | Grants | First release |
| --- | --- | --- |
| `database` | Its own SQLite database | Yes |
| `files` | Its own private file store and multipart uploads | Yes |
| `sessions` | Password hashing, visitor sessions, rate limits | Yes |
| `tasks` | Background and scheduled handler calls | Yes |
| `outbound-http` | HTTPS requests to hosts listed in the manifest | Name reserved, **not provided**. No checkpoint needs it. A manifest that requires it is refused with that explanation |

There is no capability for host paths, processes or raw sockets. Reading its own `assets/` and settings, and writing to its log, need no approval.

### 5.4 Approval

A dynamic application runs only after an operator activates it and approves its capabilities and plugin operations. Finding or staging a package grants nothing.

- A grant covers one capability, or one plugin operation from one publisher within one version range. There are no prompts per call.
- An update that adds or widens a grant needs new approval before activation. Removing one does not.
- Optional items may be declined. The application then sees `not-approved` for them.
- For a package, approval is bound to the package digest shown in the preview.
- For an unpacked folder, approval is bound to the app ID and its declared grants, so editing code during development does not prompt again. A changed declaration does.

---

## 6. Application runtime

### 6.1 Execution model

- One component per application. RustHost compiles it once at activation and keeps it ready to instantiate.
- Each request or task runs in a **fresh instance**, which is discarded afterwards. No memory survives between visitors. State belongs in the database or file store.
- Handlers are ordinary synchronous functions. Host calls that wait release the Tokio worker.
- A trap, timeout or memory failure ends that call only. The visitor gets a generic `500` or `503`; the operator sees the reason.

| Limit | Enforced by |
| --- | --- |
| Handler time | Epoch interruption: approximate elapsed time, explained below |
| Total request time | Timer covering the whole call, including host waits |
| Memory, tables, instances | Wasmtime's resource limiter |
| Concurrent requests | Semaphore with a short bounded wait, then `503` and `Retry-After` |
| Host call sizes | Limits on rows, blobs, response bodies and log output |

**What epoch interruption measures.** A timer advances a counter at a fixed interval (*provisional:* 10 ms). Compiled guest code checks the counter at function entries and loop iterations, then yields to other work or stops once its deadline has passed. This limits *approximate elapsed time in guest code*. It is not CPU-time accounting:

- it is only as precise as the interval, plus the time to reach the next check;
- it includes time when the operating system was running something else, so a handler on a busy machine may be stopped after using less CPU than the limit suggests;
- it cannot interrupt core's own host functions, which have their own limits. While the guest waits for a host call its allowance is paused. It continues afterwards with what was left, so waiting for the database is not charged and calling the host does not earn more time.

The total request timer takes effect at the same yield points and during host waits, so it is approximate too. Fuel counts executed instructions and would be repeatable, but costs more at run time. It is not used in the first release.

These rules describe the basic runtime. Calls that last longer than one response, such as a WebSocket, come later with limits of their own; see 6.9.

### 6.2 Routing order

1. `/health` and `/ready`
2. Operator redirects from `settings.toml`
3. Application routes
4. Files in `public/`
5. SPA fallback or the not-found page

Inside core this is `route_request` in [`routes.rs`](../../src/server/handler/routes.rs). Bodies and methods other than `GET`, `HEAD` and `OPTIONS` are accepted for application routes only. Static requests keep their path.

### 6.3 Host API

The API is a WIT package, `rusthost:app`. It is the single definition for every guest language and runtime provider. The complete file is [`wit/app.wit`](../../wit/app.wit). The sketch below shows its shape. It leaves out some `use` lines, and the status of a job is the record `job-status` there, because WIT does not allow a record and a function of the same name (A8).

```wit
package rusthost:app@1.0.0;

interface types {
  record error { code: string, message: string, retryable: bool }
  record field { name: string, value: string }
  type file-id = string;
  type job-id = string;
}

interface http {
  use types.{field, file-id, error};
  resource body {
    read: func(max: u32) -> result<list<u8>, error>;    // empty list = end
    form: func() -> result<form, error>;                // urlencoded or multipart
  }
  record form { fields: list<field>, files: list<upload> }
  record upload { field: string, file-name: string, media-type: string,
                  size: u64, file: file-id }
  record request {
    route: string, method: string, path: string,
    params: list<field>, query: list<field>, headers: list<field>,
    https: bool, body: body,
  }
  variant content { empty, bytes(list<u8>), file(file-id) }
  record response { status: u16, headers: list<field>, content: content }
}

interface database {
  use types.{file-id, error};
  variant value { null, integer(s64), real(f64), text(string), blob(list<u8>) }
  record rows { columns: list<string>, rows: list<list<value>> }
  query: func(sql: string, params: list<value>) -> result<rows, error>;
  execute: func(sql: string, params: list<value>) -> result<u64, error>;
  begin: func() -> result<transaction, error>;
  resource transaction {                                // dropped = rolled back
    query: func(sql: string, params: list<value>) -> result<rows, error>;
    execute: func(sql: string, params: list<value>) -> result<u64, error>;
    keep-file: func(file: file-id) -> result<_, error>; // keeps it only if committed
    commit: func() -> result<_, error>;
  }
}

interface files {
  use types.{file-id, error};
  keep: func(file: file-id) -> result<_, error>;        // make an upload permanent
  delete: func(file: file-id) -> result<_, error>;
}

interface jobs {
  use types.{file-id, job-id, error};
  record input { slot: string, file: file-id }
  record output { slot: string, file: file-id, media-type: string, size: u64 }
  enum state { queued, running, succeeded, failed, cancelled }
  record progress { stage: string, fraction: option<f32> }   // none = indeterminate
  record status { state: state, progress: option<progress>,
                  result-json: option<string>, outputs: list<output>,
                  error: option<error> }
  call: func(operation: string, args-json: string) -> result<string, error>;
  start: func(operation: string, args-json: string, inputs: list<input>,
              then: option<string>) -> result<job-id, error>;
  start-task: func(task: string, payload-json: string) -> result<job-id, error>;
  status: func(job: job-id) -> result<status, error>;
  cancel: func(job: job-id) -> result<_, error>;
  retry: func(job: job-id) -> result<job-id, error>;
}

world app {
  import database;  import files;  import jobs;   // plus sessions, assets, settings, log
  export handle: func(request: http.request) -> result<http.response, types.error>;
  // exported only when [[tasks]] is not empty:
  // export run-task: func(name: string, payload-json: string) -> result<_, types.error>;
}
```

`call` runs an immediate operation. `start` queues a job. `then` names a task from the manifest that runs once when the job reaches any final state, with the payload `{"job":"<job-id>"}`; the task reads the outcome through `status`. Operation IDs and JSON arguments are plain data, so a new plugin operation needs no change to this file.

The basic API answers a request with one complete response. It must leave room for 6.9: later kinds of response arrive as further interfaces and optional exports next to `handle`, so an application built without them keeps working. Core therefore must not assume that every request ends when `handle` returns, and must keep the parts that send a body separate from the parts that call the guest.

An import whose capability was not approved still links; its functions return `not-approved`. That lets optional features degrade without a second build of the application.

### 6.4 Database and files

**Database.** One SQLite file per application, in WAL mode with foreign keys on. One writer and a small pool of readers run on dedicated blocking threads. The application uses parameterised statements only. A SQLite authorizer denies `ATTACH`, extension loading, unsafe pragmas and every `_rusthost_` table. The operator's quota is applied as a page limit. Statements are interrupted shortly after the request deadline.

The reserved `_rusthost_` tables hold applied migrations, stored-file records, sessions and job history. Keeping them in the same file means one snapshot covers everything, and a file record can commit in the same transaction as the application's own row.

**Files.** A file is an opaque ID, an owner, a size and a media type. Contents are **immutable** once stored; replacing a file means storing a new one and changing the reference. Multipart uploads stream from the network to disk without passing through WASM memory. An upload is temporary until the handler keeps it, with `files.keep` or, together with its own rows, `transaction.keep-file`. Using it as a job input also keeps it. Temporary files are deleted when the request ends. Job outputs are kept from the start. The application deletes what it no longer needs. `content.file` lets core stream a stored file with range support, which video playback needs.

The application decides who may see a file. Core never serves `app-data/` by path. Responses that carry a session or a stored file default to `Cache-Control: private, no-store`.

### 6.5 Sessions, forgery protection and privacy

- `sessions` offers Argon2id hashing and verification, create, current, revoke and revoke-all for an application-defined subject, and a rate limiter. Accounts, roles, registration and recovery belong to the application.
- The session cookie is `HttpOnly`, `SameSite=Lax`, and `Secure` over HTTPS. Handlers never see its value.
- **Cookies ignore ports.** The site and the administration console on the same host name share a cookie jar. Core must remove its own session and administration cookies from the headers a handler receives, and must refuse a handler response that sets them.
- **Forgery checks.** For `POST`, `PUT`, `PATCH` and `DELETE` requests that carry a session, core requires one of these: `Sec-Fetch-Site: same-origin`; an `Origin` equal to the request's own origin, including port; or a valid token from `sessions.form-token`, sent as `_token` or `X-CSRF-Token`. The token matters because RustHost sends `Referrer-Policy: no-referrer`, which makes browsers send `Origin: null` on ordinary form posts, and `Sec-Fetch-Site` is absent on plain HTTP to a LAN address. Without a session, core refuses a request only if its headers show another origin, so command-line API clients keep working. A login form should include the token as well; `form-token` starts an anonymous session when there is none. `cross_origin = true` turns the checks off for a route and is shown in the approval preview.
- Handlers never receive a client address, a Tor detail or a forwarded address. The rate limiter keys on the session or on a random in-memory key that changes at each start.
- Application log lines go to a separate, bounded application log. Access logs keep their current redaction.

### 6.6 Tasks and jobs

A **task** calls the application's own `run-task` in the background. A **job** runs a plugin operation. Both share one queue, one status model and one set of limits.

```text
queued ──► running ──► succeeded
   │          ├──────► failed (code, message, retryable)
   └──────────┴──────► cancelled
```

- State changes are stored. Progress is kept in memory as the latest value only.
- Progress is a stage name plus an optional fraction. A plugin sends a fraction only when it measured one. The interface shows an indeterminate bar otherwise.
- Nothing retries automatically. `retry` creates a new job linked to the old one.
- After a crash, jobs left `running` become `failed` with `host-restarted`. Jobs still `queued` start again.
- A scheduled task that is still running skips its next turn.

### 6.7 Runtime providers

`[runtime] type` selects a provider. Core contains exactly one, `wasm`. A provider does two things: load an application, and run one call against the host API. It receives no other access.

A later `rusthost-javascript` plugin ([Plugins #13](https://github.com/csd113/RustHost-Plugins/issues/13)) would implement the same WIT-defined calls over the plugin protocol. `type = "javascript"` is reserved now and refused with "this application needs a runtime that is not installed". Core never substitutes another runtime. Nothing else about JavaScript is specified here.

### 6.8 API versions

`api = "1.0"` means major 1, minor 0. A host runs an application if the major matches and the host's minor is at least as high. After the first public release, an addition needs a higher minor and anything else a higher major, each with Connor's approval. Until then, 1.0 is revised in place (1.4).

### 6.9 Later: real-time applications

WebSockets, server-sent events and streamed responses are approved for a later checkpoint, after the basic runtime works. **Nothing of this is implemented, and no dependency is added for it before then.** The interface is designed at that checkpoint. Whatever its form, it must meet these requirements:

| Concern | Requirement |
| --- | --- |
| Declaration | A route states in the manifest that it streams or accepts WebSockets. The approval preview shows it. Until the checkpoint, such a manifest is refused as unknown |
| Backpressure | Every connection has a small, bounded buffer in each direction. A guest that writes faster than its visitor reads waits, without holding a Tokio worker or a database connection. A visitor who reads nothing is disconnected after a limit. Core never buffers without a bound, for one connection or for all together |
| Cancellation | A visitor who leaves, an update, a removal or a shutdown ends the call promptly. The guest can observe it at its next host call and is stopped after a grace period. Open transactions roll back and temporary files are deleted |
| Budgets | Open streams and sockets have their own operator limits, per application and in total, and do not use up `max_concurrent_requests`. Message size, message rate, idle time, total duration and the memory of waiting instances are limited. The handler time of 6.1 applies to each piece of work, not to the time a connection is open |
| Isolation | One connection cannot read another's memory. Messages between connections go through a host interface limited to the same application, never through shared guest memory. The checks of 6.5 apply when a connection opens: a WebSocket needs a matching `Origin`, and a revoked session ends its connections. Core still tells the guest no client address |
| Responsiveness | Ordinary pages, `/health`, administration, plugins and shutdown stay responsive while every permitted stream is open or stalled |
| Tor and other ingress | The same behaviour through `site-ingress`, with the same limits |

Until then an application polls, for example the status of a job.

---

## 7. Application lifecycle

### 7.1 Site states

**Static hosting is the default, and only the operator changes it.** The mode is a record in `runtime/app/deployment.toml`. Without that record the site is static, whatever the folder contains.

| State | Meaning | Served | Initial install allowed |
| --- | --- | --- | --- |
| `empty` | No record. `site/` is empty, or holds only the generated placeholder, byte for byte | `site/` | Yes |
| `static` | No record. Any other content, with or without an `app.toml` | `site/`, whole | No |
| `awaiting-approval` | A valid package is staged in `runtime/app/` and not yet approved. The site is unchanged | As before | No; approve or discard it |
| `requested` | The operator asked to activate the application that is unpacked in `site/`, and it is being checked and previewed | Nothing: `503` | No; approve or cancel |
| `active` | An approved application is running | Approved files in `site/public/`, and its routes | No; use Update |
| `unavailable` | Activated, but it cannot run: a missing plugin or capability, a failed migration, an invalid manifest, unsafe content, another app ID in `site/`, a damaged record | Nothing: `503` | No; repair, update or remove |

Activation is one of two deliberate actions:

- **Installing a package**, and approving its preview (7.2). Its files reach `site/` only at the commit point of 7.4.
- **Approving an unpacked application** with `rusthost-engine app approve`, or the same action in the TUI or the console. The record says `requested` before anything in `site/` is trusted, and `active` after the operator confirmed the identity, capabilities and plugin operations.

An `app.toml` in a static site causes a note in the console and in `status`: the site is served as it is, including that file, and this is how to activate an application. It changes neither the mode nor the served folder. The note and the documentation recommend to activate an application before anything secret is in its folder, because a folder in a static site is public.

Cancelling a request, or removing an application, returns to static hosting. Both are explicit. An application that was installed from a package is not cancelled, only removed (7.5). If `site/` still holds an unpacked application, RustHost warns that its handlers, migrations and assets become ordinary public files, and asks again.

The placeholder check compares against `PLACEHOLDER_HTML` in [`first_run.rs`](../../src/host/lifecycle/first_run.rs). Operating-system clutter such as `.DS_Store` does not count as content.

### 7.2 Initial installation

All three entry points call one installer:

- **Folder drop.** At startup, if the site is `empty` apart from exactly one root-level `.rha`, RustHost stages it, and installs it if it requests nothing. Two or more candidates, an invalid package or other content produce a diagnostic and change nothing. Existing content is never overwritten, and no capability is granted.
- **Administration drop zone.** Shown in first-run setup only while the site is `empty`, with a file picker. It disappears afterwards.
- **CLI or TUI.** `rusthost-engine app install <file>`.

Steps: copy to staging, validate, check compatibility and dependencies, preview, approve, create or adopt `app-data/<app-id>/`, run migrations, activate.

A static package placed in the folder by the operator activates without a prompt, because it requests nothing. A dynamic package waits in `awaiting-approval`. The placeholder keeps being served, and a headless start prints what is requested and the exact command to approve it. Plugins are never downloaded automatically.

A new package that lacks nothing but required settings or secrets can stay staged while the operator sets them. The preview is then made again from the checked copy. The approval counts for the package and for the plugin versions that the preview showed; if one of them has changed, a new preview is needed.

The installer works on a copy, so the original `.rha` is untouched if anything fails. Before a folder-dropped package replaces `site/`, the original moves from `site/` to `runtime/app/imported/`. If activation then fails, it moves back.

If `app-data/<app-id>/` already exists from an earlier removal, the preview says so. It is adopted only if the publisher matches `owner.toml` and its schema is not newer than the package's. Otherwise installation stops.

### 7.3 Update

**Update Application** is a separate action. It never installs an older version. It is refused, before anything is touched, unless:

1. the app ID equals the installed one exactly;
2. the version is higher, and the format, runtime and API are supported;
3. the publisher matches. If the installed application was signed, the update must be signed by the same key. If it was unsigned, the preview states that the publisher cannot be verified, and a signed update offers to pin its key.

There is no override. Going back to an older version is a different action, described below. An unpacked application can be updated by a package in the same way; condition 3 then treats it as unsigned. A different application goes through removal and a new installation. The preview lists the version change, new or widened grants, migrations, plugin changes and any installed files edited since installation.

**Downgrade Application** goes back to an older version on purpose. No update, folder drop or dependency ever does so by itself. Conditions 1 and 3 above apply unchanged. In addition:

- The operator confirms a preview made for exactly this package and this installed version. It names both versions, the publisher, grants that change, plugins and features that stop working, and what may happen to the data. RustHost checks all of it again before the commit point. The general confirmation of an update does not cover it.
- The older version must work here now: its format, runtime, host API, plugins with their operations, and the operator's settings.
- **Its database schema must match.** If both versions have the same schema number and the same migrations, only code changes. If the installed schema is newer, RustHost refuses, unless one of these exists:
  - a compatible backup, taken with the older schema by the same application. The operator restores it in the same action, after seeing what was recorded since then. The current database and files are set aside, not deleted;
  - a downgrade path that the application's author ships and supports for exactly these versions. The manifest has no field for this yet.
- RustHost never guesses how to reverse a migration, and never drops tables, rows or files to make an older version fit.
- The sequence of 7.4 applies, so a failure or an interruption brings back the version, database, files and settings from before.

### 7.4 Activation and recovery

`runtime/app/deployment.toml` records the state (7.1), the active app ID, version, package digest, publisher, schema number and grants. **Replacing that file atomically is the single commit point.** Every path that changes code or schema uses this sequence: update, downgrade, initial installation, adoption of kept data, and an unpacked application with a new migration.

```text
1  validate and stage new code                    site keeps serving
2  confirm; check free disk space
3  stop new requests (503), drain or cancel work
4  write journal: old and new digest, whether a database exists
5  close the database cleanly; copy it to rollback/ under a
   temporary name, sync, then rename to its final name
6  run pending migrations in one transaction
7  rename site/ → rollback/site, staging → site/
8  load and instantiate the new component         no application code runs
9  replace deployment.toml                        ◄── commit point
10 set aside operator files, delete journal and rollback data, resume
```

If a step before 9 fails, RustHost undoes the change and resumes the old version. At startup, before serving, it does the same if it finds a journal:

- `deployment.toml` already holds the **new** state from the journal: finish step 10. If that fails, for example because a file cannot be read, the journal and the files stay, and the change is never undone. An active application keeps running. Everything that would change the record is refused, before anything is stopped, until step 10 has worked.
- Otherwise, undo. If the database copy exists under its final name, delete `database.sqlite`, `-wal` and `-shm`, then restore the copy. If `rollback/site` exists, move the new code from `site/` to the rollback folder and put the old one back as `site/`. Then set aside the operator's files from the new code, as in step 10, and discard the rest. They never get into the restored site. If one cannot be moved, the journal and the files stay, the site stays closed, and the next attempt goes on.

Undo can be repeated safely if it is interrupted. If the journal says there was no earlier database, undo deletes the one just created. If there was one but no finished copy, migrations had not started and the database is left alone.

In step 10, files in the old `site/` that the operator added or edited, meaning anything that does not match its `package.sums`, move to `runtime/app/removed/` and are reported. An unpacked folder moves there whole, and so does one whose `package.sums` is not that of the package. Nothing that is there already is replaced: the folder then gets a number.

This covers a stop between the migration commit and the code swap. Stored files need no copy: they are immutable, migrations are SQL only, and no application code runs before the commit point.

**Application migrations** belong to the application's author and change only the application's own tables. They are plain SQL files, applied in order. Each applied file's hash is recorded, and a changed one is refused. There are no reverse migrations; 7.3 says when an older version can run. An author who has not yet released a version edits the existing file and recreates the development data instead of adding a step. For an unpacked application, steps 7 and 8 only reload the code in place, the journal and `deployment.toml` record the schema number instead of a digest, and a failure restores the database and leaves the application `unavailable`.

### 7.5 Removal and data deletion

| | Remove Application | Delete Application Data |
| --- | --- | --- |
| Effect | Stops it and removes its code; restores the placeholder | Permanently deletes `app-data/<app-id>/` |
| Keeps | All of `app-data/`, plugins, engine settings | Everything else |
| Allowed when | Installed | The application is not installed |
| Confirmation | Administrator password | Administrator password, plus typing the app ID after a summary of what is lost |

Files the operator added or edited are never deleted by Remove. Whatever does not match `package.sums` is left in `runtime/app/removed/` and reported. An application that was never packaged is moved there whole.

The password is verified on the server for each action, even in a signed-in session. Verification is rate-limited and returns a single-use authorization bound to that session, action and target. The password is never logged or stored. The CLI and TUI ask for the same password on the terminal. They accept no flag, environment variable or pipe for it, so neither action can be scripted by accident. An operator who forgot the password resets it locally first.

There is no factory reset. A clean start means a new data directory.

---

## 8. Plugins

### 8.1 Package layout

A native `.rhp` targets one OS and CPU. The layout and manifest below show that case. A portable `.rhp` targets `wasm32-wasip2` and replaces the native `[process]` with `[component]`, declaring one module under `bin/` and the separate [plugin interface](../../wit/plugin/plugin.wit). See the [component author guide](../rhp-agent-guide.md) for an example and the current limits. Both use the same approval, operation and package lifecycle rules.

```text
plugin.toml                    required
package.sums                   required
package.sums.minisig           optional
bin/rusthost-image[.exe]       the declared executable
schemas/*.json                 operation, status and settings schemas
README.md  LICENSE             required
licenses/  bin/…  share/…      optional support files
```

### 8.2 Manifest

```toml
format = 1
id = "rusthost-image"
name = "Image"
version = "0.1.0"
description = "Convert, resize and clean still images"
license = "MIT"
homepage = "https://github.com/csd113/RustHost-Plugins"
issues = "https://github.com/csd113/RustHost-Plugins/issues"
settings = "schemas/settings.json"

[compatibility]
protocol = [1]                       # protocol versions it can speak
target = "aarch64-apple-darwin"      # Rust target triple

[process]
executable = "bin/rusthost-image"
helpers = []                         # further programs in bin/
lifecycle = "on-demand"              # or "persistent"

[limits]                             # defaults; the operator can change them
max_concurrent_jobs = { default = 2 }
worker_threads = { default = 2, min = 1 }
job_timeout = { default = "2 min" }

[[operations]]
id = "rusthost-image.convert"
summary = "Convert a JPEG or PNG image to WebP"
permission = "Read the chosen image and write a converted copy"
since = "0.1.0"
kind = "job"                         # "request", "job" or "service"
callers = ["app", "plugin", "operator"]
params = "schemas/convert.params.json"
result = "schemas/convert.result.json"

[[operations.inputs]]
slot = "source"
media = ["image/jpeg", "image/png"]

[[operations.outputs]]
slot = "image"
media = ["image/webp"]
```

A persistent plugin that needs a host service and offers no callable work:

```toml
[process]
executable = "bin/rusthost-arti"
lifecycle = "persistent"

[[host]]
capability = "site-ingress"
required = true
reason = "Forward onion-service visitors to the public site"

[[operations]]
id = "rusthost-arti.onion-service"
summary = "Publish the site as a Tor onion service"
permission = "Connect to the Tor network and serve the public site"
since = "0.1.0"
kind = "service"
callers = ["operator"]
status = "schemas/status.json"       # shape of its status data
```

A plugin that uses another:

```toml
[[plugins]]
id = "rusthost-image"
version = "^0.1"
operations = ["rusthost-image.convert"]
required = false
reason = "Turn video preview frames into WebP"
```

| Field | Rule |
| --- | --- |
| `format`, `id`, `name`, `version`, `description`, `license` | Required |
| `[compatibility]` | Required. Declare exactly one of `[process]` and `[component]` |
| `[process]` | Native executable. `helpers` defaults to none, `lifecycle` to `on-demand` |
| `[component]` | Portable on-demand provider. Requires `module`, `interface` and packaged target `wasm32-wasip2` |
| `operations[]` | At least one. `id`, `summary`, `permission`, `since`, `kind` and `callers` are always required |
| ↳ `params`, `result` | Required for `request` and `job`; not allowed for `service` |
| ↳ `inputs`, `outputs` | `job` only. `slot` and `media` required; `min` and `max` count files and default to 1 |
| ↳ `status` | Required for `service`; not allowed otherwise. A `service` operation needs a persistent plugin |
| `host[]` | `capability`, `required` and `reason` required |
| `plugins[]` | `id`, `version`, `operations`, `required` and `reason` required. `publisher` optional, a full minisign public key; default: this plugin's own publisher |

`[limits]` accepts exactly these keys in the manifest and in the operator's `settings.toml`: `max_concurrent_jobs`, `max_concurrent_requests`, `worker_threads`, `job_timeout`, `request_timeout` and `max_job_output`. Each has a host default when the manifest omits it.

### 8.3 Operations

- An operation ID is the plugin's own ID, a dot and a name: `thing.bops` belongs to plugin `thing`. An ID outside the plugin's namespace is an error.
- The manifest is the complete list and the only discovery source. Operators and developers can read it without running the plugin. A call to anything else fails with `unknown-operation`.
- Two installed plugins cannot share an ID, so an operation ID always has one provider.
- `since` is the first version with the operation. Removing one, or changing it incompatibly, needs a new major plugin version (or minor, below 1.0). Callers state their needs with a version range.
- `permission` is the sentence shown to the operator who approves it.
- Internal helper functions are not listed.

| Kind | Use | Runs |
| --- | --- | --- |
| `request` | Small, quick answers. JSON in and out, short deadline, no files | Immediately, within limits |
| `job` | Work with files, progress or noticeable duration | Through the job queue |
| `service` | The continuous work of a persistent plugin | While the plugin is enabled |

### 8.4 Schemas

Arguments, results, status and settings use one subset of JSON Schema 2020-12:

`type` (one of `object`, `array`, `string`, `integer`, `number`, `boolean`), `properties`, `required`, `additionalProperties: false` (mandatory on objects), `items`, `enum`, `minimum`, `maximum`, `minLength`, `maxLength`, `minItems`, `maxItems`, `default`, `title`, `description`.

No references, patterns or combinators. An unsupported keyword is an error at packaging and installation. Core validates arguments before the plugin sees them, and results before the caller does.

### 8.5 Settings and secrets

A settings schema is an object of scalar properties with three extra annotations:

```json
{
  "type": "object",
  "additionalProperties": false,
  "properties": {
    "quality": {
      "type": "integer", "minimum": 1, "maximum": 100, "default": 80,
      "title": "WebP quality", "description": "Higher looks better and is larger",
      "x-unit": "%", "x-apply": "next-job"
    },
    "relay_password": {
      "type": "string", "title": "Relay password",
      "x-secret": true, "x-apply": "restart"
    }
  }
}
```

The operator's file has two tables. `[limits]` holds budgets that core understands and enforces; `[settings]` holds the plugin's own values.

```toml
# plugins/rusthost-transcode/settings.toml
[limits]
max_concurrent_jobs = 1
worker_threads = 4
job_timeout = "30 min"

[settings]
audio_bitrate_kbps = 128
```

- The file is created with defaults at installation, written atomically and kept across updates. Operators can validate, save, and reset one value or all of them to defaults.
- Core renders the controls from the schema. Plugins supply no HTML or JavaScript.
- `min` and `max` on a limit are for real technical constraints. A plugin must not use them to impose a preference.
- `x-apply` is `next-job` (default) or `restart`. Running jobs keep the values they started with. A persistent plugin reads `worker_threads` when it starts, so interfaces ask for a restart after a change.
- After an update, values the new schema rejects stop activation, and the preview names them. Values it no longer knows are kept in the file and ignored.
- Secret values live in `secrets.toml`, never in `settings.toml`. The interface can replace or clear one, never show it. A plugin receives only its own.
- Keys a plugin generates itself, such as an onion identity, belong in its `state/`.

Applications use the same schema format, files and controls under `app-data/<app-id>/`.

### 8.6 States and lifecycles

`enabled` is a stored choice and is independent of installation. An installed plugin is in one of these states:

| State | Meaning |
| --- | --- |
| `disabled` | Never starts |
| `idle` | On-demand, no process running |
| `starting`, `running`, `stopping` | A process exists |
| `backing-off` | A persistent plugin failed and will restart |
| `unhealthy` | The restart budget is used up. Waits for the operator |
| `unusable` | Wrong platform or protocol, changed files, or a missing required dependency |

**Portable components** run on demand. Each call uses a fresh Wasmtime store under the broker’s concurrency limits. Disabling drains and cancels work through the same manager. Guest failure ends that invocation. The following process rules cover native plugins.

**On-demand** (default). One process runs **at most one call at a time**. Core starts up to `max_concurrent_jobs` processes for jobs, and separately up to `max_concurrent_requests` for immediate requests, so a long job never blocks a quick question. It may reuse an idle one for a short period (*provisional:* 10 s). Cancelling or crashing one job therefore cannot harm another. Several processes can share `state/`, so a plugin that writes there must lock it.

**Persistent.** One process runs while the plugin is enabled and may handle several calls at once.

| Event | On-demand | Persistent |
| --- | --- | --- |
| Process exits or breaks protocol | Its job fails with `plugin-crashed`. Nothing restarts | Active calls fail. Restart with increasing delay |
| Repeated failure | Each job reports its own | After the budget (*provisional:* 5 restarts in 10 minutes) it becomes `unhealthy` |
| Disable or shutdown | Drain, then cancel, then stop the tree | Same. Never triggers a restart |

Every stop ends with killing the whole process tree. A failure never affects core, administration or other plugins.

### 8.7 Isolation limits

Portable components receive a restricted host interface, job-scoped file handles and optional approved OS randomness. They have no ambient access to the host filesystem or network.

Native plugins run with the operator’s OS privileges. RustHost takes the following precautions for these programs.

- a cleared environment, no inherited files, a working directory of `state/`, no shell;
- only its own settings and secrets, and only the files of its current job;
- calls limited to its declared and approved operations.

A malicious native plugin running as the same user could still read other files. The installation screen must say so.

---

## 9. Plugin protocol

This section describes native IPC. Portable components use [typed imports and exports](../rhp-agent-guide.md#dispatch-and-permissions) for the same broker operations.

### 9.1 Framing

Messages travel over the child's stdin (host to plugin) and stdout (plugin to host). Each is a 4-byte big-endian length followed by that many bytes of UTF-8 JSON, an object with a `type`. The maximum is 1 MiB. Standard error is free text for the plugin's log, with a size limit.

A frame that is too large, malformed or unexpected is a protocol violation. The host stops the process. When stdin closes, the plugin must stop its work and exit, so a host crash leaves no orphans.

### 9.2 Messages

| Direction | `type` | Fields besides `type` | Purpose |
| --- | --- | --- | --- |
| host → plugin | `hello` | `protocols`, `plugin`, `state_dir`, `limits`, `settings`, `secrets`, optional `streams` | Opens the session |
| plugin → host | `ready` | `protocol`, `plugin` | Accepts it |
| both | `call` | `id`, `operation`, `args`, `timeout_ms`; from the host also `caller` and, for jobs, `job`; from a plugin also `parent` and optional `inputs` | Runs an operation |
| both | `reply` | `call`, then `result` and optional `outputs`, or `error` | Ends a call |
| both | `progress` | `call`, `stage`, optional `fraction` (0 to 1) | Latest progress. The host relays it to a calling plugin |
| both | `cancel` | `call` | Stops a call the sender made. The `reply` still follows |
| plugin → host | `status` | `state` (`starting`, `ready`, `degraded`, `failed`), optional `message`, optional `data` | Health of a persistent plugin. `data` matches its status schema |
| host → plugin | `settings` | `settings`, `limits` | New values marked `next-job`; complete tables, not changes |
| host → plugin | `ping` | `id` | Liveness of a persistent plugin |
| plugin → host | `pong` | `id` | Answer |
| host → plugin | `shutdown` | `timeout_ms` | Finish, then exit |

Each side numbers its own calls with increasing integers. In `reply`, `progress` and `cancel`, `call` refers to the number chosen by the side that made the call. Exactly one `reply` ends each call.

The host picks no version: `ready` returns the highest version both sides support. If there is none, the plugin exits without sending `ready`, and the host reports `incompatible`. An ID or version that differs from the manifest is a failure. Adding an optional field is compatible, and readers ignore fields they do not know. After the first public release, anything else needs a new protocol version (1.4).

### 9.3 Example: image conversion

```json
{"type":"hello","protocols":[1],"plugin":{"id":"rusthost-image","version":"0.1.0"},
 "state_dir":"/srv/rusthost-data/plugins/rusthost-image/state",
 "limits":{"worker_threads":2},"settings":{"quality":80},"secrets":{}}

{"type":"ready","protocol":1,"plugin":{"id":"rusthost-image","version":"0.1.0"}}

{"type":"call","id":1,"operation":"rusthost-image.convert",
 "caller":{"kind":"app","id":"media-studio"},
 "args":{"lossless":false},"timeout_ms":120000,
 "job":{"id":"j_7f3c9a","dir":"/srv/rusthost-data/runtime/jobs/j_7f3c9a",
        "max_output_bytes":104857600,
        "inputs":[{"slot":"source","path":"in/1","media":"image/png","size":48213}]}}

{"type":"progress","call":1,"stage":"encoding"}

{"type":"reply","call":1,"result":{"width":1280,"height":720},
 "outputs":[{"slot":"image","path":"out/image.webp","media":"image/webp"}]}
```

An error replaces `result`:

```json
{"type":"reply","call":1,"error":{"code":"unsupported-input",
 "message":"The file is not a valid PNG image","retryable":false}}
```

`message` is shown to the operator and the application. It must not contain paths, secrets or file contents.

Shared error codes: `invalid-arguments`, `unknown-operation`, `not-approved`, `not-installed`, `disabled`, `incompatible`, `unavailable`, `queue-full`, `limit-exceeded`, `timed-out`, `cancelled`, `plugin-crashed`, `host-restarted`, `unsupported-input`, `internal`. Plugins may add their own, prefixed with their ID.

### 9.4 Files

Large data never travels as JSON.

- Each job gets a private folder with `in/`, `out/` and `work/`. The plugin sees neither original names nor `app-data/` paths.
- Inputs appear in `in/` as hard links on Unix, where stored files have mode `0400`, so a faulty plugin cannot alter the original in place. On Windows, and where links are unavailable, they are copies. So are files that a plugin passes on from its `work/` or `out/`, because it may still change them; they keep their mode.
- The plugin writes only to `out/` and `work/`.
- On success the host checks each declared output: a regular file inside `out/`, a declared slot, an allowed media type and size. It then moves the files into the caller's store and records them with the job result in one transaction. The caller sees all outputs or none.
- The host measures the folder during the job and stops a plugin that exceeds `max_output_bytes`.
- On failure or cancellation nothing is published, and the folder is deleted.

### 9.5 Streams

Streams serve network forwarding and live data. The host creates one private local endpoint per running plugin that needs it: a Unix socket in an owner-only folder, or a Windows named pipe that rejects remote clients. If the socket path would exceed the platform limit (about 104 bytes on macOS), the host uses an owner-only folder under the system temporary directory instead.

`hello` carries `streams`: the address and a random token for each granted stream kind. The token is valid for that kind until the process ends and can be used for many connections. For every visitor or data flow, the plugin opens a new connection and first sends one frame:

```json
{"open":"site-ingress","token":"…"}
```

After the reply `{"ok":true}` the connection carries raw bytes until either side closes. The operating system provides backpressure. The number of open connections is limited, and all of them close when the process ends.

**`site-ingress`** is the only stream in the first release. The bytes are HTTP/1.1, handled by the same `handler::handle` function as a normal connection, which already accepts any async stream. It reaches the public site only. The administration listener is a different service with no route from here. These connections count against the shared connection limit, under the plugin rather than under an address. A visitor who takes nothing of a response loses the connection after `[server] response_idle_secs` (*provisional:* 60 s, from 5 to 3600), as on the public listener; request headers keep their five-second limit. If accepting fails for a reason that may pass, such as a shortage of file descriptors, the host tries again after 1 ms to 1 s and open connections go on. If the endpoint is broken for good, the host ends the process and shows the reason; the restart rules of 8.6 then apply.

Streams declared by an operation, needed by RustWave, will use the same mechanism when that plugin is built. Shared memory is not used.

### 9.6 Cancellation and deadlines

1. The host sends `cancel`, or the deadline passes.
2. The plugin stops its work and child processes and replies with `cancelled`.
3. Without a reply in time (*provisional:* 5 s), the host kills the process tree. For a persistent plugin it first fails that call, and restarts the process only if it also stops answering `ping`.

### 9.7 Calls between plugins

A plugin sends `call` to the host with an operation of another plugin.

- The operation must be declared in its `[[plugins]]` and approved at installation.
- `parent` is the number of the host's call that the plugin is working on. It is required for every on-demand plugin. A persistent plugin may omit it for its own background work, which then runs as the plugin itself with no application access. With a parent, the original caller's identity, remaining deadline and cancellation carry over. The called plugin gains nothing else from the caller.
- `inputs` entries are `{"slot", "path", "media"}`, where `path` is inside the parent job's `in/`, `work/` or `out/`. Outputs arrive in the parent's `work/`, and the `reply` lists their paths. A call without a parent cannot pass files.
- Dependency cycles are refused at installation, update and enabling, counting optional dependencies too.

**Limits on nested calls.** A *root call* is one started by the application, an operator or a plugin's own background work. The root and every call made beneath it form one *call tree*. Nesting must not be a way around limits, and must not deadlock.

| Limit | Key in `settings.toml` `[plugins]` | Provisional default | When reached |
| --- | --- | --- | --- |
| Nesting depth below the root | `max_call_depth` | 4 | `limit-exceeded` |
| Nested calls open at once in one tree | `max_nested_per_tree` | 4 | `limit-exceeded` |
| Nested calls made during the life of one tree | `max_calls_per_tree` | 64 | `limit-exceeded` |
| Nested calls open at once in the whole instance | `max_nested_calls` | 2 × `max_active_jobs` | `queue-full`, retryable |

"Open" means running or waiting. These four limits refuse a call **immediately**. A call never waits for them.

- **Admission.** A root job starts only when its application, instance and plugin slots are all free, and takes them together. It never holds one while waiting for another.
- **Nested calls** take no application or instance job slot. The root job already holds one. They count against the limits above, and each needs a slot of the called plugin. That is the only thing a nested call may wait for, and it goes ahead of queued root jobs for that plugin.
- **Requests stay small.** While serving a `request`, a plugin may call only `request` operations. A quick question therefore cannot start jobs outside the job limits.
- **No deadlock.** A running call can therefore wait only for a plugin that its own plugin depends on. The dependency graph has no cycles, so neither do the waits. The broker also refuses a call to any plugin already in the current chain, including the caller itself. Every wait ends at the tree's deadline.
- **Shared budget.** The whole tree has one deadline, the root's. A nested call may ask for less time, never more. All files written by the tree count against the root job's `max_job_output`. Cancelling the root cancels everything beneath it.
- **Accounting.** Job history and monitoring attribute nested work to the root and its caller, as well as to the plugin that ran it.
- **Calls without a parent** start a new tree. A job needs a free instance job slot and a slot of the called plugin; a request needs a request slot of the called plugin. If none is free they are refused, not queued. A plugin must name the parent for any work it does on behalf of a call. The host cannot prove that it did, but the instance limits still apply and the call still cannot cause a deadlock.

The number of plugin processes is also limited by the sum of the per-plugin limits in 11.3.

### 9.8 Host services for plugins

A plugin asks for a host service with `[[host]]`, and the operator approves it at installation. The set grows only when a plugin needs a new one:

| Service | Plugin | When |
| --- | --- | --- |
| `site-ingress` | Arti | Checkpoint 2 |
| Certificate and challenge handling | ACME | With that plugin |
| Consistent application snapshot and restore | Backup | With that plugin, on the primitives of 7.4 |
| Read-only status | Dashboard | With that plugin |
| Verified sign-in results | Security | With that plugin |

Email, Search, Documents, Storage, Image and Transcode need none: operations, files and settings are enough. Adding an ordinary operation never requires a core release. Adding a host service does.

---

## 10. Catalogues, trust and dependencies

### 10.1 Sources

The built-in `official` source points to immutable releases in [csd113/RustHost-Plugins](https://github.com/csd113/RustHost-Plugins/releases). Core contains no plugin list. See section 10.6 for how it verifies the source and each package.

A custom source has a name, an HTTPS location and one minisign public key. A custom GitHub repository `owner/repo` maps to `catalogue/catalogue.json` and `catalogue.json.minisig` on its default branch. RustHost shows the location and full public key and requires confirmation. Adding a source installs nothing. Removing one leaves installed plugins alone.

### 10.2 Catalogue

```json
{
  "format": 1,
  "serial": 7,
  "generated": "2027-01-10T12:00:00Z",
  "publisher": { "name": "RustHost", "homepage": "https://github.com/csd113/RustHost-Plugins" },
  "plugins": [{
    "id": "rusthost-image",
    "name": "Image",
    "summary": "Convert, resize and clean still images",
    "releases": [{
      "version": "0.1.0",
      "protocol": [1],
      "notes": "First release.",
      "host": [],
      "plugins": [],
      "artifacts": [{
        "target": "aarch64-apple-darwin",
        "url": "https://github.com/…/rusthost-image-0.1.0-aarch64-apple-darwin.rhp",
        "size": 5242880,
        "sha256": "…"
      }]
    }]
  }]
}
```

- `serial` increases with each publication. RustHost refuses a catalogue older than the last one it verified for that source.
- `host` and `plugins` list the same entries, with the same keys, as `[[host]]` and `[[plugins]]` in the plugin manifest. If the downloaded manifest differs, the package is refused.
- Unknown fields are ignored, so an older host can read a newer catalogue. An unknown `format` is refused.
- For custom sources an invalid entry is reported and skipped. An invalid signature or an incomplete official catalogue rejects the whole file and keeps the last good copy.
- RustHost contacts a source only when the operator presses **Check for Plugin Updates** or installs something. An installation can ask for the newest catalogues first, as the Tor setup does. If a usable source then cannot be read, nothing is installed, because another publisher could look like the only one that offers the plugin. Requests carry no identifier. Results are cached per source and shown with their age.
- Release notes are rendered as plain text or a safe Markdown subset, with no remote content.

### 10.3 Trust rules

| Case | Result |
| --- | --- |
| Official download with a matching GitHub release, or custom download with a matching signature, plus matching size, SHA-256 and manifest | Install offered, publisher shown as verified |
| Catalogue download: anything does not match | Refused. No "install anyway" |
| Local `.rhp` signed by a key RustHost already trusts | Publisher shown as verified, even offline |
| Local `.rhp` signed by an unknown key | "Signed by an unknown publisher", with the key. Needs explicit trust. Does not add a source |
| Local `.rhp` without a signature | "Unverified publisher" warning. Needs explicit trust |
| Local `.rhp` with an invalid signature, or signed by a revoked key | Refused |
| Replacing a plugin with one from another key, or unsigned after signed | Refused as an update, except after a confirmed key change (10.6). Otherwise the operator removes the plugin first; its settings and state are kept, and reusing them needs confirmation |
| A local or catalogue package older than the installed version, or than the one that left settings or state | Refused, unless the operator confirms a downgrade for exactly this package (10.4). Every other rule of this table still applies |
| Switching between an official installation, a custom publisher and an unsigned file | Refused as an update. Removal keeps settings and state. Reuse by a different publisher requires confirmation |
| A newer unsigned local `.rhp` over an unsigned installation | Allowed as an update, with the same warning and approval. Nothing proves who made it, so reusing the settings and state needs confirmation as well |
| An unsigned local `.rhp` after an unsigned one with this ID was removed | The very same package gets its settings and state back. For any other one, reusing them needs confirmation |
| A plugin named `rusthost-…` outside the official source | Marked "not from the RustHost project" |

Custom downloads must be signed inside as well, by the same key as the catalogue. Keys are compared in full; minisign's short key ID is only a hint. Private keys never enter a repository, a package, a log or a RustHost installation. Key changes and revocation are covered in 10.6.

### 10.4 Installing, updating and removing

**Installation** is: obtain, verify, stage, preview, confirm, move into `package/`, start once to check the handshake, then enable if the operator chose to. The preview shows identity, publisher, version, platform, size, operations with their permissions, host services and dependencies. Dropping a file on the Plugins page never runs anything.

An `.rhp` copied into `plugins/`, or unpacked by hand into `plugins/<plugin-id>/package/`, is listed as "found, not installed". It goes through the same validation and approval.

**Update.** Checking and installing are separate actions. After confirmation, RustHost drains the plugin, moves `package/` to `package.previous/`, activates the new version and waits for `ready`. If that fails, the previous version comes back. After a successful update, `package.previous/` stays, and the version that was in it before is deleted; until then it is set aside in `package.older/`, so a failed update leaves both versions as they were. Files that do not match their `package.sums` are never kept as the previous version. `install.toml` records the active package digest and is replaced only after `ready`; at startup, a `package/` that does not match it is replaced by `package.previous/`. A plugin must not change its `state/` in a way the previous version cannot read before it has reported `ready`. Core and other plugins keep running.

**Downgrade.** An operator can go back to an older version by choosing it: a file, or `<id>@<version>` from a catalogue. Checking for updates, updating and resolving dependencies never choose an older version than the one that is installed or left its data.

- The preview shows both versions, the publisher, that the package fits this platform and protocol, every plugin that uses this one and whether it still finds what it needs, and saved settings that the older version does not know. It needs an answer of its own (`--downgrade`), which `--yes` does not give and which does not cover `--trust-unverified` or `--reuse-data`.
- It is refused for a wrong or revoked signature, another publisher, another platform or protocol, an installed plugin that needs a newer version or a missing operation, and saved settings that the older version rejects.
- An installed plugin that needs the newer version blocks it even if it is replaced in the same step, because it stays if its own replacement fails. The operator removes it first; its data is kept.
- An older version than a removed one counts as a downgrade too, whoever made the removed one. For another publisher it needs `--reuse-data` as well (10.3).
- The approval counts for the exact package and the exact installed and removed plugins of the preview. Signers, publisher and data are checked again before anything changes and before the change is recorded.
- **RustHost cannot know whether the older version understands the plugin's state.** It says so and names the folder to copy first. The older version starts on a copy, while the original waits in `state.before/`. If it does not become `ready`, or RustHost is interrupted, version, settings and state are back as before. Once it is ready, the copy is the state and the original is deleted, so only the operator's own copy helps against damage that shows later.
- Settings and secrets are never changed. Values that the older version does not know stay in the file without effect.

**Disable and remove** list the affected application features and dependent plugins first. The operator may proceed anyway. The application then gets `disabled` or `not-installed` errors, or becomes `unavailable` if the plugin was required. Removal keeps settings, secrets and state; deleting those is a separate confirmed action.

### 10.5 Dependencies

- The resolver considers installed plugins and trusted catalogues. For each dependency it picks the newest stable, compatible version from the named publisher.
- If no publisher is named, a plugin's dependency defaults to that plugin's own publisher. An application's dependency is looked up in every trusted source: a single match is proposed, and several are listed for the operator to choose from.
- It never switches publisher, accepts a cycle, or picks an older version than the installed one or the one that left its data, unless the operator named that version. A conflict is reported with both requirements.
- The preview lists every required and optional dependency with reason, source, version, size and state. **Install with dependencies** confirms the parent and all required ones together. Optional ones are separate choices.
- All packages are verified before the first is activated. Activation runs in dependency order. If one fails, those already active stay, the rest stop and the result is reported per package.
- Offline, RustHost lists the exact files that are missing and accepts them in any order.
- The same resolver handles plugins that an application requires.

### 10.6 Official releases and custom signing keys

**Official releases.** The [publishing workflow](https://github.com/csd113/RustHost-Plugins/blob/main/.github/workflows/release.yml) builds only the selected plugin. A protected tag on the approved main commit, successful ordinary CI and owner review gate publication. The workflow checks the native builds, packages, platform and manifest against the installer reader. It compares draft assets with the reviewed bytes before publishing. It then checks the immutable release, downloads the assets again and verifies [GitHub release attestations](https://docs.github.com/en/code-security/concepts/supply-chain-security/immutable-releases) for each. A post-publication failure requires operator investigation. Never replace a published asset.

A stable release carries an updated `catalogue.json` alongside its packages. The catalogue advances one serial and retains earlier versions and other plugins. A prerelease does not advance the stable catalogue. There is no separate catalogue commit, PR, project signing key or password.

**Managed installation.** RustHost uses HTTPS and the public GitHub API. It checks the repository name and numeric ID, the immutable published stable release, GitHub Actions author and uploader, exact tag and asset location, size and SHA-256. It checks the latest catalogue before caching it and queries the selected package's own tag at download time, including for older versions. The cache cannot authorize a package by itself. The normal archive, manifest, content, compatibility, permission, preview and activation checks still apply. RustHost requires no GitHub client or login and does not verify attestations locally.

The official source is a distinct publisher for updates, data reuse and grants. An offline copy has no GitHub provenance. An unsigned local file still needs a separate approval, even if the same bytes were released on GitHub.

**Custom sources.** Publishers manage their own keys. For a change the operator sees both keys and confirms once for the source and exact pair. This covers plugins from that source and files signed by the old key. Stale confirmations fail. Installation rechecks trust after review. A revoked key remains revoked even after approval of its successor. Already installed plugins stay under operator control. There are no background requests.

---

## 11. Management, budgets and monitoring

### 11.1 One management service

Core gets one internal management service. The CLI, the TUI and the administration console are clients of it. Long actions return a progress stream with real phases.

| Area | Actions |
| --- | --- |
| Packages | build, inspect, validate (both formats; build is `.rha` only) |
| Application | status, install, approve, cancel a request, update, downgrade, remove, delete data, settings (read, validate, save, reset) |
| Plugins | list, install, enable, disable, update, downgrade, remove, restart, call, settings (read, validate, save, reset), secrets, dependency impact |
| Tor hosting | status, install; everything else as for any plugin |
| Sources and keys | list, add, remove, check for updates, change a key, revoke a key locally |
| Jobs | list, cancel, retry |
| Monitoring | enable, read, create report |

```text
rusthost-engine package build ./my-app          rusthost-engine plugin install image.rhp
rusthost-engine package inspect app.rha         rusthost-engine plugin check-updates
rusthost-engine app install app.rha             rusthost-engine plugin settings rusthost-image
rusthost-engine app approve                     rusthost-engine source add owner/repo
```

The application commands are `status`, `install`, `update`, `downgrade`, `approve`, `cancel`, `remove`, `kept-data`, `delete-data`, `settings` and `secret`.

`plugin call` runs an operation that lists `operator` in `callers`. It is also how checkpoint 1 is tested:

```text
rusthost-engine plugin call rusthost-image.convert --args '{"lossless":false}' \
    --input source=photo.png --out ./converted
```

Its inputs are copied from, and its outputs moved to, the paths the operator names.

If no instance is running, the CLI takes `instance.lock` and works directly. If one is running, the CLI sends the request to it through the owner-only control socket in `runtime/control/`, using the framing of 9.1. Access to that socket equals access to the account that runs RustHost.

Unknown words and options are errors.

### 11.2 Builder and developer tools

**`.rha`.** The builder, inspector and validator live in core. The builder takes a folder with a compiled handler, validates it, and writes a reproducible, unsigned archive. It never compiles source code. The administration console may only choose folders under paths the operator has allowed. It offers the finished file as a download.

**`.rhp`.** Plugin authors use `rusthost-pack`, a small command in the package crate:

```text
rusthost-pack plugin --manifest plugin.toml --binary target/release/rusthost-image \
    --target aarch64-apple-darwin --out dist/
rusthost-pack sign dist/rusthost-image-0.1.0-aarch64-apple-darwin.rhp --key publisher.key
rusthost-pack catalogue dist/ --serial 7 --key publisher.key
```

`sign` works for both formats. Signing stays in this tool so that a RustHost server never handles a private key. Third-party authors run it wherever they keep their key. Official publication uses GitHub release attestations (10.6).

**Crates.** Two library crates join the RustHost repository, which becomes a Cargo workspace:

| Crate | Contents | Used by |
| --- | --- | --- |
| `rusthost-package` | Container, manifests, schema subset, sums, signature checks, `rusthost-pack` | Core, plugin authors, CI |
| `rusthost-plugin` | Protocol message types and the Rust SDK | Core uses the types; plugins use the SDK |

Both crates follow the workspace lint policy. RustHost-Plugins and third-party authors use them through a **pinned Git revision** of this repository. Publishing to crates.io is deferred until Connor decides it is appropriate.

The SDK is Rust-only and small: declare handlers, receive typed arguments and settings, report progress, observe cancellation, open files and streams, call other plugins, stop cleanly.

```rust
// Illustrative.
fn main() -> rusthost_plugin::Result<()> {
    Plugin::from_manifest(include_str!("../plugin.toml"))?
        .job("rusthost-image.convert", convert)
        .run()
}
```

Application authors in Rust use the published WIT file with the standard `wit-bindgen` crate. No application SDK is planned for the first release.

### 11.3 Budgets

Core enforces two independent sets: what the application may consume, and what each plugin may run. A job must fit both, plus the instance-wide limits. Calls between plugins have further limits in 9.7. All values are *provisional* until they are measured during integration testing.

Application limit keys, in table order: `handler_time`, `request_timeout`, `handler_memory`, `max_concurrent_requests`, `max_upload`, `max_file_storage`, `max_database`, `max_queued_jobs`, `max_active_jobs`.

| Budget | Set in | Default | Enforcement |
| --- | --- | --- | --- |
| Handler time | App `[limits]` | 5 s | Approximate elapsed time in guest code (6.1) |
| Request duration, excluding upload | App | 30 s | Approximate elapsed time (6.1) |
| Memory per handler instance | App | 64 MiB | Strict for guest memory; core's own overhead is extra |
| Concurrent requests | App | 32 | Strict |
| Upload size per request | App | 512 MiB | Strict |
| Stored files; database size | App | 10 GiB; 1 GiB | Strict |
| Queued; active jobs | App | 50; 4 | Strict |
| Concurrent jobs; requests per plugin | Plugin `[limits]` | From its manifest, else 1; 2 | Strict |
| Worker threads per job | Plugin | From its manifest | Passed to the plugin, which must obey. Observable through monitoring |
| Job deadline | Plugin | From its manifest | Elapsed time. Cancelled at the deadline, killed after the grace period (9.6) |
| Job output size | Plugin | 4 GiB | Checked during and after the job |
| Active root jobs, all plugins | `settings.toml` `[plugins]`, `max_active_jobs` | Number of CPU cores, at least 2 | Strict |
| Queued root jobs, all plugins | `settings.toml` `[plugins]`, `max_queued_jobs` | 50; at least 1 | Strict |
| Nested calls | `settings.toml` `[plugins]` | See 9.7 | Strict |
| Plugin memory or CPU ceiling | — | — | Not enforced. No portable method; shown in monitoring |

The two queue limits are independent. The application's `max_queued_jobs` bounds what one application may have waiting. The one in `[plugins]` bounds every root job that waits in the instance, whoever started it, and an application's jobs count against both. Only waiting counts: a job that can start at once is accepted while the queue is full, and nested calls never use a place in it.

An application cannot raise its own limits. A full queue returns `queue-full` at once. Jobs start in order within a plugin, and plugins take turns, so a long video queue does not delay an image. Messages name the limit, its value and where to change it.

### 11.4 Monitoring and reports

Monitoring is off by default and local. When enabled for a native plugin, core samples CPU and memory of its process tree at a fixed interval and keeps a short history in memory. CPU is shown as a percentage of one core, so 250% means two and a half cores. Values the platform cannot supply are labelled unavailable, not zero.

**Generate anonymous resource report** produces text for one plugin: its ID and version, OS and architecture, sample length, current and peak CPU and memory, configured limits, job counts and operation names. It contains no addresses, host names, paths, file names, account details, logs or content. The operator reads and edits it, then copies it or opens a prefilled issue at the `issues` address from the manifest. RustHost never submits it.

### 11.5 Administration console

[#39](https://github.com/csd113/RustHost/issues/39) defines the console. This specification adds these constraints:

- It is a separate listener (proposed port 9080) with its own router and session store. A failure to bind it does not stop the site.
- It answers only requests whose `Host` is a loopback name or a configured address, which stops DNS-rebinding pages from reaching it. State-changing requests, login included, also need an `Origin` on that list, port included, or a token. `SameSite` is not enough, because a page on the site's port is the same site as the console's port.
- It works with every plugin disabled and the application `unavailable`.
- `admin`/`admin` works on loopback only.
- First-run setup offers **"Install Arti plugin to enable Tor hosting (recommended)"**. The terminal console does so on its Tor page, which later shows the state. Tor hosting is the one place where core names a plugin: its ID, and the fields `phase`, `onion_address` and `bootstrap_percent` of its status. The recommended path selects a compatible stable release from the official source only. Skipping is offline. Operators can use the generic manager for local packages or an explicitly selected custom source. Generic service health determines availability. The additional status fields are optional display details, pending P1.

---

## 12. Implementation checkpoints

Each checkpoint is usable and testable on its own. None may depend on a later one.

| # | Checkpoint | Issues | Does **not** need |
| --- | --- | --- | --- |
| 1 | Plugin protocol and manager | #62 | Any real plugin, runtime, web console |
| 2 | Arti serves a static page | #68 B, Plugins #9 | Runtime, `.rha`, database, web console |
| 3 | Dynamic runtime | #58 | Any real plugin, `.rha` |
| 4 | Image to WebP | Plugins #6 | Transcode, `.rha` |
| 5 | Video to WebM | Plugins #4 | `.rha` |
| 6 | Both at once on several cores | #62 D | `.rha` |
| 7 | Combined `.rha` demo | #64 | — |
| 8 | Real-time applications | None yet; after #58 | Any real plugin, `.rha` |

The web console (#39) proceeds alongside. The CLI and TUI are sufficient for checkpoints 1 to 6. Checkpoint 7 needs the console's listener, login and password store for the drop zone and for confirmed removal. Checkpoint 8 builds on checkpoint 3 only and holds back no other one; its place in the order is not decided.

### Checkpoint 1: plugin protocol and manager

**Build:** the workspace and both crates; container, sums and signature checks for `.rhp`; `plugin.toml`; schema subset; process supervision for both lifecycles; broker, job queue and job files; settings and secrets; instance lock, control socket, CLI and TUI pages; catalogue, sources and dependency resolver; `rusthost-pack`.

**Done when** a small fixture plugin that declares `thing.bops` can be packaged, imported offline, approved and called from the CLI with no change to core, and:

- undeclared operations and invalid arguments are refused;
- one crashed job and one crash-and-recover sequence of a persistent fixture behave as in 8.6;
- one plugin calls another while every job slot is taken, without deadlock; a chain that is too deep, or a dependency cycle, is refused; and a missing required dependency is reported;
- a test catalogue, signed with a disposable test key, installs and updates it, and a wrong hash or key is refused.

Calls from an application are checked at checkpoint 3.

### Checkpoint 2: Arti static-site proof

**Build:** `site-ingress`; the generic status display; the first-run prompt; the plugin itself in its own repository.

**Done when** a fresh installation with one `index.html` returns exactly that page through its onion address from a separate Tor client; the address survives restart, disabling and a plugin update; stopping or breaking the plugin leaves local HTTP unaffected; and no administration path is reachable through the onion.

### Checkpoint 3: dynamic runtime

**Engine evaluation (completed).** The original spike covered these questions.

- release binary size and idle memory, before and after;
- first and cached compile time and the latency of a small handler on the test machine;
- the cost of epoch checks, and how closely the handler limit is met on an idle and a busy machine;
- whether generated bindings satisfy the lint policy;
- whether a plain `wasm32-wasip2` handler imports only what 2.2 provides.

A6 in [section 14.2](#142-amendments) records Connor’s acceptance of the Apple Silicon Mac measurements on 2026-12-24. This supersedes the original desktop and Raspberry Pi measurement gate. No Raspberry Pi test is required. Native Linux ARM64 checks continue independently.

For [#71](https://github.com/csd113/RustHost/issues/71), matched Rust 1.101.0 release builds on an Apple M2 Pro served [Postboard](https://github.com/csd113/RustHost-Apps/blob/main/rustpost-demo/README.md) with 12 posts. With 32 connections and 100,000 requests to `GET /posts`, pooling raised throughput from 21,077 to 23,561 requests/s and reduced p99 latency from 2.53 to 1.71 ms. The default 32 requests and four jobs reserved about 3.5 GiB more virtual address space at idle. Peak resident memory including the overload check rose from 42.8 to 47.9 MiB. These are single-run Mac measurements.

**Build:** `app.toml` and unpacked applications; the activation state of 7.1; approval; routes and bodies; the host API; database, migrations and their recovery; files, sessions and tasks; plugin calls through the broker.

**Done when** a small unpacked site offers records that survive a restart, a login that keeps two test accounts apart, a private upload and download, and a call to the checkpoint 1 fixture; a runaway handler is stopped without affecting other requests; and static sites behave as before. In addition:

- a static site with an `app.toml` in any letter case, valid or not, is served exactly as without it;
- after activation was requested, no response contains `app.toml`, a handler, a migration or a private asset: not while it is pending, with an invalid manifest, with a missing capability, with a damaged record, or after a restart;
- nothing in the host API or in core's response handling rules out 6.9. WebSockets, server-sent events and streamed responses are not part of this checkpoint.

### Checkpoint 4: Image

**Done when** the unpacked demo page accepts a dropped or picked JPEG or PNG, shows honest progress, and previews and downloads a valid WebP. Failure and cancellation leave nothing behind.

### Checkpoint 5: Transcode

**Done when** the same page does this for a video and a playable WebM, with progress that the plugin measured. Which codec library the plugin uses is its own matter; OxideAV is selected, subject to validation there. A short `job_timeout` stops one job, its child processes and its partial output, and an ordinary job still completes.

### Checkpoint 6: simultaneous conversions

**Done when** an image and a video convert at the same time from one page with separate progress and correct outputs, combined CPU use exceeds one core on real work, lowering the limits visibly takes effect, and site and administration requests stay responsive. Record hardware, limits and measurements, and use them to set the defaults in 9.7 and 11.3. This is a short functional check, not a benchmark suite.

### Checkpoint 7: combined `.rha`

**Build:** the `.rha` builder and installer, folder drop, drop zone, update, recovery, removal and data deletion.

**Done when** the proven demo, extended with a persistent conversion history, is packaged and installed on a clean host, and:

- an update with one application-owned migration keeps its records, files and settings;
- a process stopped between migration and code activation recovers to a matching pair, without the backup plugin;
- a differently identified package renamed to match is refused, with site and data untouched;
- an attempted import over an existing site changes nothing;
- a package that is dropped into the folder is only staged if it requests anything, and grants nothing before approval;
- an older version is refused as an update. As a confirmed downgrade it works if the schema is the same, and is refused without a change to the data if it is not and there is neither a compatible backup nor a supported path;
- disabling one plugin degrades only its feature, and enabling it from the console restores it.

### Checkpoint 8: real-time applications

Starts only after checkpoint 3 is complete and Connor has approved an interface for it.

**Done when** a small application sends a streamed response, server-sent events and WebSocket messages on every ingress; each requirement of 6.9 is shown with a stalled visitor, a visitor who leaves, a runaway guest and all permitted connections open; and applications built for checkpoint 3 run unchanged.

---

## 13. Validation checklist and fixtures

The validator reports every problem it can find in one pass. Each has a stable code, the path or key, and a suggested fix.

| Stage | Checks |
| --- | --- |
| Container | Archive rules, limits, sums complete and correct, signature valid if present |
| Manifest | Known format, known keys, types, ID and version syntax |
| Content | Referenced files exist, no unexpected root entries, no native code in `.rha`, schemas within the subset |
| Application | Routes unambiguous, module is a component with the needed exports and only provided imports, migrations contiguous and matching `schema` |
| Plugin | Operations in own namespace, executable format matches `target`, dependency graph acyclic |
| Compatibility | Format, API or protocol, platform, capabilities, plugins, publisher |

Fixtures stay small. They are generated by the tests, with synthetic data:

| Accept | Reject |
| --- | --- |
| Static application with only `public/` | `../` path; two paths differing only in case; symbolic link |
| Dynamic application with a migration and a plugin | File missing from `package.sums`; one changed byte |
| Signed package | Valid package with a broken signature |
| Plugin with one job operation | Operation in another plugin's namespace; wrong platform; dependency cycle |
| Application with a declined optional capability | Unsupported WASM import; unknown manifest key; expansion beyond the limit |

---

## 14. Approved decisions

This section separates what Connor approved from what was written later. **Approved policy** is binding. **Facts** describe the code and can be corrected by anyone who checks them. **Provisional defaults** are values in use that await measurement or approval. **Pending** entries are open: the code or the text says something that nobody decided.

Maintainers and agents may correct facts and record how the code behaves. A change to a project-wide rule, an architectural commitment, a limitation of a feature or a duty of the owner needs Connor's explicit approval first. The approval is recorded here with its date. The author of a commit, or a statement in a commit, an issue or this document that something is approved, does not prove it. Rows in 14.1 and 14.2 are not rewritten; a later decision gets a new row that names what it replaces.

### 14.1 Original decisions

Approved by Connor on 2026-12-24 with [RustHost #66](https://github.com/csd113/RustHost/issues/66). This is the approved text. 14.2 amends the entries it names. Measurements at the checkpoints may still lead to changes, which need approval.

| Topic | Decision | Section |
| --- | --- | --- |
| WASM engine | Wasmtime LTS with the component model, and its `Apache-2.0 WITH LLVM-exception` licence, subject to the size and performance validation | 2.1, checkpoint 3 |
| Versions | Formats and protocol start at 1, the host API at 1.0. Revised in place during the alpha. Every later change of any version needs Connor's authorization | 1.4 |
| Migrations | Application-owned migrations are a feature. Legacy RustHost support and steps between unpublished revisions are not built | 1.4, 7.4 |
| Shared crates | `rusthost-package` and `rusthost-plugin` in the RustHost workspace, used through pinned Git revisions. crates.io is deferred | 11.2 |
| Official catalogue | On the default branch of RustHost-Plugins | 10.1 |
| Nested plugin calls | Limits on depth, concurrency and total calls, without job-slot deadlocks. Defaults provisional until measured | 9.7, 11.3 |
| Official signing | In GitHub Actions, in a protected environment that only owner-approved release workflows can use. Backup, rotation and revocation are defined | 10.6 |
| Third-party and unsigned packages | Publishers use their own keys. Unsigned local packages stay installable after a clear warning | 10.3, 10.6 |
| Plugin folder | Package files in `plugins/<id>/package/`, separate from settings and state, so they can be swapped and rolled back whole. Replaces the flat sketch in #62 | 3 |
| Application data | `app-data/<app-id>/`, because data outlives a removed application. Replaces the flat sketch in #58 | 3 |
| Media tools | None in core. The Transcode plugin replaces the FFmpeg profiles mentioned in #58 | 1.3 |
| Operation discovery | From the manifest only, so operations can be inspected and approved before anything runs | 8.3 |
| Data deletion | Only after the application is removed | 7.5 |
| `.rha` builder | Builds unsigned packages. `rusthost-pack` signs, away from servers | 11.2 |
| First-run prompt | Core names `rusthost-arti` once, as #68 requires, and no other plugin | 11.5 |

**Left out of the first release on purpose:** several applications per instance, a marketplace, JavaScript or other runtimes, SDKs in other languages, shared memory, background update checks, automatic key rotation, WebSockets and server-sent events, outbound HTTP from applications, downgrades, and hard CPU or memory ceilings for plugins.

### 14.2 Amendments

Approved by Connor on 2026-12-24, after a governance audit of the edits that followed 14.1.

| # | Topic | Decision | Replaces | Section | State |
| --- | --- | --- | --- | --- | --- |
| A1 | Governance | Agents correct facts and record behaviour. They do not change rules, commitments, limitations or owner duties without explicit approval. Approved decisions are kept as approved, with a dated record of amendments | — | 14 | In force |
| A2 | Signing-key rotation | A key that core knows as official is not an approved successor by itself. The operator sees both keys and confirms once for each source. The exact pair is recorded and checked again at activation. A revoked key stays revoked | Clarifies "Official signing" | 10.6 | Implemented for plugins |
| A3 | Real-time applications | WebSockets, server-sent events and streamed responses will be supported, at a later checkpoint after the basic runtime | "WebSockets and server-sent events" in the list of 14.1, as a permanent exclusion | 6.9, checkpoint 8 | Design only |
| A4 | Explicit activation | Static hosting is the default. A manifest in `site/` does not switch the mode or the served folder. Installing an approved `.rha` or approving an unpacked application does. From then on, everything fails closed | The rule that `app.toml` in `site/` selects application mode | 3, 7.1, 7.2 | Design only |
| A5 | Explicit downgrades | An operator may go back to an older compatible plugin or application version on purpose. Nothing downgrades by itself. Unknown risk to data is stated, never denied | "downgrades" in the list of 14.1, and "Downgrades are refused" | 7.3, 10.4, 10.5 | Implemented for plugins; design only for applications |

Approved by Connor on 2026-12-24 for [RustHost #58](https://github.com/csd113/RustHost/issues/58), after the measurements of checkpoint 3.

| # | Topic | Decision | Replaces | Section | State |
| --- | --- | --- | --- | --- | --- |
| A6 | WASM engine | The measured cost of Wasmtime 48.0.12 is accepted, from a spike on an Apple Silicon Mac only. The Raspberry Pi that checkpoint 3 names was not measured. The engine starts only when an application needs it. The pooling allocator is left for [#71](https://github.com/csd113/RustHost/issues/71) | Completes "WASM engine" in 14.1 | 2.1, checkpoint 3 | Implemented |
| A7 | Dependencies | `BSD-2-Clause` is allowed for `zstd-sys`, besides the licence of Wasmtime. Seven more crates may exist in two versions: `base64`, `toml`, `toml_datetime`, `winnow`, `thiserror`, `thiserror-impl`, `embedded-io`. Any other needs a new approval | — | 2.1 | Implemented |
| A8 | Host API syntax | The sketch of 6.3 is corrected where it was not valid WIT: `request`, `response` and `error` are imported into the world, and the record and the function `status` in `jobs` get different names | The sketch in 6.3 | 6.3 | Implemented |
| A9 | WASI interfaces | `wasi:io/{poll,error,streams}` and `wasi:cli/terminal-*` are linked as well, bounded and without a real terminal, because every ordinary handler imports them. Sockets, HTTP and unknown imports are still refused before anything runs | Completes the table in 2.2 | 2.2 | Implemented |
| A10 | Explicit activation | No change to A4. Its state is now: implemented for an unpacked application, design only for `.rha` | — | 7.1 | Record of the code |

Record of the code after [RustHost #64](https://github.com/csd113/RustHost/issues/64), 2026-12-25. It decides nothing new.

| # | Topic | Decision | Replaces | Section | State |
| --- | --- | --- | --- | --- | --- |
| A4, A10 | Explicit activation | No change | — | 7.1, 7.2 | Implemented for packages as well |
| A5 | Explicit downgrades | No change | — | 7.3 | Implemented for applications whose versions have the same schema. If the installed schema is newer, a downgrade is always refused, because neither a compatible backup nor a supported path exists. See P8 |

Approved by Connor on 2026-12-25 for [RustHost #64](https://github.com/csd113/RustHost/issues/64), following the package lifecycle audit and repair.

| # | Topic | Decision | Replaces | Section | State |
| --- | --- | --- | --- | --- | --- |
| A11 | ZIP container writer | Retain the existing strict, deterministic writer in `rusthost-package` shared by the engine and `rusthost-pack`, alongside the strict reader. The `zip` crate remains test-only. Preserve the approved archive format, limits, integrity and signing boundaries | Section 2's original writer choice; resolves P13 | 2, 4.1, 11.2 | Implemented |

Connor requested GitHub-native release provenance and SHA-256 checks for official plugin publishing on 2026-12-27.

| # | Topic | Decision | Replaces | Section | State |
| --- | --- | --- | --- | --- | --- |
| A12 | Official plugin publishing | Use immutable GitHub releases and verify their attestations during publication. RustHost checks the pinned repository over HTTPS, immutable release metadata and package SHA-256 at installation without a client tool or login. Keep custom-source key approval, local warnings, operator controls and ordinary CI | Official catalogue and official signing in 14.1, official-key provisions of A2. P5 and P9 no longer apply | 10.1–10.6 | Implementation in the private alpha. Live publication remains separate |

On 2026-12-31 Connor requested adoption of pooling if a matched application trial showed a meaningful benefit at reasonable cost ([#71](https://github.com/csd113/RustHost/issues/71)).

| # | Topic | Decision | Replaces | Section | State |
| --- | --- | --- | --- | --- | --- |
| A13 | WASM allocation | Enable Wasmtime pooling for eligible dynamic applications with on-demand fallback. Static hosting remains independent | Deferral in A6 | 2.1, checkpoint 3 | Implemented, measured on Apple Silicon |

Approved by Connor on 2027-01-01.

| # | Topic | Decision | Replaces | Section | State |
| --- | --- | --- | --- | --- | --- |
| A14 | Operator interfaces | The authenticated web admin panel is the required operator interface for plugin management. The TUI remains a lightweight status display; plugin-specific TUI menus and parity are not acceptance requirements. Preserve relevant headless CLI support and the shared management service. | Mandatory duplicate TUI integration and validation requirements, including RustHost-Plugins #2 | 14.2, management interfaces | In force |
| A15 | WASM engine | Follow the latest stable Wasmtime release, starting with 52.0.1. Keep the approved feature set and allocation policy | LTS-only selection in 14.1 and 2.1 | 2.1 | Implemented |
| A16 | TLS | Update Rustls and explicitly select its AWS-LC provider for server TLS and plugin downloads. Retain the operating system’s trust roots for downloads | The ring provider and implicit client builder | 2 | Implemented |
| A17 | Duplicate dependencies | Retain the latest dependencies and allow only the [15 additional names](../../CONTRIBUTING.md#code-and-dependency-policy) required by the two digest families and Windows bindings. Keep `multiple_crate_versions` enabled and remove obsolete exceptions | Extends A7 | 2 | Implemented |
| A18 | Cache dependency | Allow `MPL-2.0` only for `option-ext 0.2.0`, required by Wasmtime’s compilation cache via `directories` and `dirs-sys` | — | 2.1 | Implemented |
| A19 | Portable plugins | Connor requested implementation of [#82](https://github.com/csd113/RustHost/issues/82) on 2027-01-01. Support a separate versioned component interface, immediate calls, bounded file jobs and approved OS randomness through the existing broker and package lifecycle. Retain native plugins and existing version numbers. | Native-only packaging in 8.1 | 8, 9 | Alpha implementation. Numerical resource limits remain provisional. |

### 14.3 Edits after the approval

Reviewed on 2026-12-24: every change to this document since 14.1, and the behaviour behind it. Being listed here approves nothing.

**Facts.** Kept as corrections or as a record of the code.

| Commit | Edit |
| --- | --- |
| `889b70e`, `cf10314` | Status of the checkpoints at the top |
| `2f716fc` | The executable is `rusthost-engine`. The instructions for the amendments confirm that name |
| `07abd93` | Files that a plugin passes on are copied (9.4). `package.previous/` and `package.older/` during an update (10.4) |
| `4bb0d41` | A persistent plugin reads `worker_threads` when it starts (8.5). A failed accept does not end the endpoint (9.5) |
| `cf10314` | Tor hosting is a row in the list of actions (11.1) |
| #39 | Status at the top. Files that the administration page received wait in `runtime/admin/uploads/` (3). The page is a client of the management service (11.1). The original page showed disabled `.rha` controls pending the package implementation in [#64](https://github.com/csd113/RustHost/issues/64) |
| #64 | Status at the top. The list of application commands (11.1). A strict writer in `rusthost-package`, shared by the engine and `rusthost-pack`, makes every archive; the `zip` crate only makes test archives (approved in A11, formerly P13). An installed package ends only by its removal, and cancelling is for a package that waits or an unpacked application (7.1). If the cleanup of a completed change fails, nothing else can be changed until it works (7.4). A new package that only lacks settings or secrets waits for them, and an approval counts only for the plugins that the preview showed (7.2). The administration page now has working controls for `.rha` packages |
| 2026-12-26, #62 and #64 | The [Notes walkthrough](https://github.com/csd113/RustHost-Apps/blob/main/notes/README.md) exercises a portable package and a native test plugin. The console supports individual optional grants and application settings. The administration page can take a missing dependency to a separate plugin review using a previously checked catalogue. At that point the real media demonstrations were outstanding |
| 2026-12-26, #62 B–E and #64 | Image and Transcode work separately and [together](https://github.com/csd113/RustHost-Apps/blob/main/media-workshop/README.md) through the standard guest API. [Media Workshop](https://github.com/csd113/RustHost-Apps/blob/main/media-workshop/README.md) packages the combined folder with account-scoped history and private downloads. An Apple Silicon trial used both unsigned development plugins, including reduced worker limits, settings, restart, application update and dependency recovery. The provisional defaults are unchanged |
| With the amendments | Core has an instance lock and rejects unknown options. Core reads packages with its own ZIP reader. The FFmpeg examples are gone |

**Provisional defaults.** In use, not approved as final values.

| Commit | Value |
| --- | --- |
| `07abd93` | `[plugins] max_queued_jobs`: 50 for the whole instance, separate from an application's own limit (11.3) |
| `4bb0d41` | `[server] response_idle_secs`: 60 s, from 5 to 3600, for visitors and for `site-ingress` (9.5) |
| #39 | Administration page (11.5): port 9080, on by default. A session ends after 12 hours, or 60 minutes without use; at most 16 at a time. Ten attempts to sign in or to change the account within five minutes per address, or per /64 network with IPv6. 64 connections, 32 per address. Twenty seconds for the head of a request, ten for a JSON body, 30 between two parts of an uploaded file, and a minute for the next request on an open connection. At most three seconds of the shutdown time. An uploaded package is kept for ten minutes at most, and deleted when it was installed or its review was cancelled |
| #64 | `[packages] max_app_size`: 512 MiB, the value of 4.1. `[packages] build_folders`: the folders from which the administration page may build (11.2), none by default. A package that it built is kept for ten minutes. The password, entered again for a removal or a deletion (7.5), allows that one action for two minutes; at most 16 such approvals exist at a time |

**Superseded by A12.** The official signing key questions under A2 no longer apply.

| # | Decision | Former question |
| --- | --- | --- |
| P5 | A2 | An installation accepts the official key it uses first. A package under an earlier official key is then refused, even if core still lists that key as active. Should the choice be tied to something else, or earlier active keys be accepted? |
| P9 | A2 | An operator can add a custom source that uses an official key which is still unconfirmed for the official source, such as a mirror. Adding it with that key counts as the confirmation for this source, so new plugins install from it. Should the pending official change block that too? |

**Pending.** Each question still needs a decision. Current behavior and historical proposals do not establish owner policy.

| # | Commit | Question |
| --- | --- | --- |
| P1 | `cf10314` | The approved row "First-run prompt" was replaced by "Tor hosting", which lets core also read `phase`, `onion_address` and `bootstrap_percent` from the status of `rusthost-arti`. The approved row is back in 14.1. The text of #68 asks for such a status, but does not say that core may know these names. Is the wider exception wanted (11.5)? |
| P2 | `cf10314` | An earlier implementation searched every trusted catalogue. The recommendation now requires the official one as specified by #68. Should the recommendation ever include other sources (11.5)? |
| P3 | `cf10314` | If a source with a usable key cannot be read during an installation that refreshes the catalogues, nothing is installed (10.2). Is that the wanted trade between safety and availability? |
| P4 | `4bb0d41` | Reusing settings and state for another unsigned package needs `--reuse-data`, also for a newer version of the same plugin (10.3). Is that wanted for developers who work without a key? |
| P6 | A3 | The place of checkpoint 8 in the order, its issue, and its limits |
| P7 | A4 | The names of the states `requested` and `awaiting-approval`, and whether `status` should warn more loudly about an unpacked application in a static site |
| P8 | A5 | How an application declares a supported downgrade path. This would be a new manifest field. Also, whether core or the backup plugin takes the compatible backup. Until this is decided, every downgrade to an older schema is refused |
| P10 | #39 | Which addresses may the administration page listen on, apart from loopback? Today: only a private one, that is RFC 1918, 100.64.0.0/10, link-local and unique local addresses, with a manual certificate and a changed sign-in. Public addresses, `0.0.0.0` and `::` are refused, and no setting overrides this. The approved text asks for explicit configuration and changed credentials, not for this list or for HTTPS (11.5) |
| P11 | #39 | Are any rules wanted for the administrator's password? Today there are none, except that it has 1 to 1024 bytes and no line break, and that the password `admin` works on loopback only |
| P12 | #39 | The page keeps the token of its session in the storage of the browser, so that a reload does not sign the operator out. The cookie, which no script can read, is needed as well. Is that wanted, or should a reload ask again? |
