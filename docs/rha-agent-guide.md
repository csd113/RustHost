# Build a RustHost application (.rha): agent reference

**Audience:** coding agents and developers building applications for RustHost Engine 2.0.0-alpha.1. This guide uses the implemented application API 1.0, package format 1, and Rust toolchain pinned by this repository. It is a practical companion to the [WIT contract](../wit/app.wit), [application platform specification](architecture/application-and-plugin-platform.md) and [operator reference](operations.md#applications), not a new specification. Inspect the actual source and the target engine revision if any detail differs. Do not apply the legacy RustHost 1.x documentation to the engine alpha.

## 1. Start with these decisions

- **Static application:** HTML, CSS, browser JavaScript and optional browser WebAssembly in `public/`. No server handler, database or plugin required.
- **Dynamic application:** compile the backend to a WebAssembly **component**, with the `rusthost:app@1.0.0` world, and package the browser assets alongside it. RustHost is the HTTP server, database provider, file store, session provider and job supervisor. Do not create a second web server or assume direct access to the host OS.
- **Native plugins:** separate `.rhp` packages for the host OS/CPU, installed and approved by the operator. Applications request specific operations; they do not bundle or launch plugin executables.
- Choose a stable application ID, the smallest necessary grants, a database schema if needed, and clear behavior when an optional plugin is missing. Keep business rules, role checks, data ownership and presentation in the application.
- Rust with `wasm32-wasip2` and `wit-bindgen` is the demonstrated server-side toolchain. Other languages may generate browser Wasm, or a compatible server component if their tooling supports the exact WIT and allowed imports. A raw .wasm module or renamed native executable is not automatically a server component. Do not claim another language works until package validation and actual execution succeed.
- Approved RHA language priorities: Rust (demonstrated), C/C++ (WASI SDK and WIT bindings), TinyGo (WASI Preview 2), and TypeScript (JavaScript componentization with WIT bindings). Go, JavaScript, Python, C# and Blood are additional candidates. These are priorities for SDK examples and verification, not claims that every toolchain currently works with RustHost. Keep the engine language-agnostic; do not add a host-side interpreter or relax component imports just to accommodate a language.

## 2. Source of truth and examples

| Need | Reference |
| --- | --- |
| Exact functions, records, resources and world names | [wit/app.wit](../wit/app.wit) |
| Manifest fields, package layout and lifecycle | [Platform specification](architecture/application-and-plugin-platform.md#5-applications), [manifest parser](../crates/rusthost-package/src/manifest/app.rs) |
| Built-in limits and CLI commands | [Operations](operations.md#applications), `rusthost-engine --help` (global help) |
| Interactive plugin debugger, optional operations, local samples and bounded stress runs | [Playground](../demos/playground/README.md), [registry](../demos/playground/src/operations.json), [manifest](../demos/playground/app/app.toml) |
| Login, transactional uploads, private records, optional plugin and tasks | [Notes source](../tests/fixtures/notes/src/lib.rs), [manifest](../tests/fixtures/notes/app/app.toml), [migration](../tests/fixtures/notes/app/migrations/0001_init.sql) |
| Image/video jobs, progress, cancel and durable results | [Media Workshop](../tests/fixtures/media-workshop/README.md) |
| A public feed with private drafts and optional media | [Postboard](../tests/fixtures/rustpost-demo/README.md) |
| Native operations and their argument/result schemas | [RustHost-Plugins](https://github.com/csd113/RustHost-Plugins), each plugin's `plugin.toml` and `schemas/` |
| Existing real-host integration evidence | [Contributing](../CONTRIBUTING.md#validate-changes), [application integration tests](../tests/plugins/apps/) |

If a requested capability is not present in WIT or the compatible installed plugin's manifest, report the gap instead of inventing a binding, shell command, or direct database/file access.

## 3. Application layout and manifest

Keep guest source and its Cargo files **outside** the compiled application input directory. Copy the WIT from the matching engine revision into the guest's source tree, or reference it there. Do not edit the engine WIT to make an application compile.

```text
my-app/                         source project (not packaged)
  Cargo.toml
  Cargo.lock
  src/lib.rs
  wit/app.wit                   exact engine contract
  app/                          compiled package input
    app.toml
    public/
      index.html
      style.css
    handlers/app.wasm           compiled server component; dynamic only
    assets/                     private read-only templates/data
    migrations/0001_init.sql    database only
    schemas/settings.json       optional operator settings
    LICENSE                     recommended
    README.md                   recommended
```

Only permitted root entries are accepted. The builder generates `package.sums` and, if separately requested, packaging tools can sign it. Do not handcraft checksum files, put native executables in the package, or include guest sources, local data, build files or credentials. Public browser WebAssembly belongs in `public/`, not `handlers/`.

Minimal static `app.toml`:

```toml
format = 1
id = "hello"
name = "Hello"
version = "0.1.0"
```

Minimal dynamic manifest:

```toml
format = 1
id = "hello"
name = "Hello"
version = "0.1.0"

[runtime]
type = "wasm"
api = "1.0"
module = "handlers/app.wasm"

[[routes]]
name = "home"
path = "/"
methods = ["GET"]
```

Add only the relevant blocks. Example for uploads, authentication, a database and an optional Image operation:

```toml
[database]
provider = "sqlite"
schema = 1

[[routes]]
name = "upload"
path = "/uploads"
methods = ["POST"]
max_body = "65 MiB"

[[routes]]
name = "item"
path = "/uploads/{id}"
methods = ["GET"]

[[capabilities]]
name = "files"
required = true
reason = "Accept uploads and keep approved results"

[[capabilities]]
name = "sessions"
required = true
reason = "Sign in and restrict each account's files"

[[tasks]]
name = "record-result"

[[tasks]]
name = "maintain"
every = "10 min"

[[plugins]]
id = "rusthost-image"
version = "^0.1"
operations = ["rusthost-image.convert"]
required = false
reason = "Offer optional image conversion"
```

- `[database]` and `[[tasks]]` imply their own capabilities. Migrations start at 1, run in order without gaps, and the schema number is the last migration. Never edit a migration already applied; make a later one for an approved app schema change.
- Routes have unique names; literal segments beat parameters. `{id}` matches one segment; a final `{name...}` can match the remaining path. Equally specific overlapping routes for the same method are invalid. `/health` and `/ready` belong to the engine. Default request body limit is 1 MiB, capped by the operator's limit. Keep normal same-origin forgery protection.
- Declare an explicit compatible plugin version range, operation IDs and whether each dependency is required. Only approved operations are callable. A missing required dependency can close the entire app; make genuinely optional features optional.
- Optional `settings = "schemas/settings.json"` belongs at the top level of the manifest; see [the actual schema](../tests/fixtures/notes/app/schemas/settings.json). Use operator settings for configuration and secret settings for credentials. No secrets in package files, fixture data or output logs.

## 4. Compile the server component (Rust)

For a standalone Rust guest, use a Cargo library with `crate-type = ["cdylib"]`, Rust edition 2024, the repository's current Rust version, and the proven `wit-bindgen` dependency from [Notes' Cargo.toml](../tests/fixtures/notes/Cargo.toml). A new guest should have its own lockfile and a local copy of the matching `wit/app.wit`. Keep it separate from the native engine workspace.

The following shows the minimal component entrypoint using the `app` world (no tasks). Use world `app-with-tasks` and implement `run_task(name, payload)` if the manifest declares tasks.

```rust
mod bindings {
    wit_bindgen::generate!({
        world: "app",
        path: "wit",
        pub_export_macro: true,
    });
}
use bindings::{Guest, rusthost::app::{http::{Content, Request, Response}, types::{Error, Field}}};

struct App;
bindings::export!(App with_types_in bindings);

impl Guest for App {
    fn handle(request: Request) -> Result<Response, Error> {
        let (status, body) = match request.route.as_str() {
            "home" => (200, "Hello from RustHost"),
            _ => (404, "Not found"),
        };
        Ok(Response {
            status,
            headers: vec![Field {
                name: "content-type".into(),
                value: "text/plain; charset=utf-8".into(),
            }],
            content: Content::Bytes(body.as_bytes().to_vec()),
        })
    }
}
```

Build the actual guest and copy its component to the manifest path. Example from the RustHost checkout for the existing runnable Notes guest:

```sh
rustup target add wasm32-wasip2   # only if absent
cargo build --locked --release --target wasm32-wasip2 \
  --manifest-path tests/fixtures/notes/Cargo.toml --target-dir target/apps
```

Use the target WASM artifact, not the native artifact. For a new application, replace the manifest path and resulting crate artifact name. The engine does not invoke Cargo during packaging. A native engine build is necessary only when a compatible engine binary is not already available; see [building RustHost](../CONTRIBUTING.md#build-and-run).

## 5. Complete guest API map

All signatures below are the WIT names; generated Rust bindings usually translate hyphens to underscores. Use the generated types, not a hand-written ABI. Functions returning an error use `Error { code, message, retryable }`. Implement expectation failures explicitly, and handle errors without exposing host details or sensitive data to visitors.

### HTTP and routing

The host calls `handle(request) -> result<response, error>` for a declared route. Read `request.route` for its manifest name; `method`, `path`, `params`, `query`, `headers` and `https` describe the request. Host cookies and visitor addresses are not available. Return a status, headers, and one of `Content::Empty`, `Content::Bytes` or `Content::File`.

| Interface | Use |
| --- | --- |
| `http.body.read(max)` | Consume the next bounded byte chunk; empty means EOF. Use for JSON or other supported raw bodies. |
| `http.body.form()` | Read URL-encoded/multipart form fields and opaque upload records. Use either read or form once, not both. |
| `http.response` | Status, permitted headers, and content. Use real HTTP statuses, correct content types and escaped or safely serialized user content. |

A file ID is not a filesystem path. `Content::File` streams a stored file through the engine (including range support); select it only after the app's authorization check. Do not return raw guest pathnames or implement a duplicate HTTP listener.

### SQLite

| Function | Use |
| --- | --- |
| `database.query(sql, params)` | Query using bound values and read the typed columns/rows. |
| `database.execute(sql, params)` | Perform a statement and return changed-row count. |
| `database.begin()` | Start one transaction. |
| `transaction.query(sql, params)` | Query in the same transaction, including supported statements that return rows, as in Notes. |
| `transaction.execute(sql, params)` | Execute within the transaction. |
| `transaction.keep-file(file)` | Retain a file atomically with the application's database change. |
| `transaction.commit()` | Commit; dropping without commit rolls back. |

Values are null, integer, real, text or blob. Use bound placeholders, parameterized owner/role predicates and bounded paginated queries. Host-managed SQLite uses WAL and foreign keys. Do not access reserved `_rusthost_` tables, attach other databases, load extensions or change protected pragmas. FTS5 is permitted by the host authorizer ([source](../src/app/database/guard.rs)); verify actual migrations, triggers and queries through the guest API for a search feature.

### Files

| Function | Use |
| --- | --- |
| `files.keep(file)` | Make a request's upload permanent. Prefer the transaction form for related rows. |
| `files.delete(file)` | Retire an unused file after updating the authoritative application records. |

Uploads arrive as `field`, `file-name`, `media-type`, `size` and opaque `file`. Filename and declared media type are claims, not proof. Files remain immutable. Temporary uploads disappear unless retained or used as a queued job input. Job output files have host IDs; keep an application-owned mapping of those IDs and their owner. Use a durable retirement list for failed deletes as shown in Notes. Never expose private files solely because a caller knows their IDs.

### Accounts and sessions

| Function | Use |
| --- | --- |
| `sessions.hash-password(password)` | Host password hashing (Argon2id). Store the hash, not the password. |
| `sessions.verify-password(password, hash)` | Check a submitted password. |
| `sessions.create(subject)` | Create a session for an application-defined account identifier after authentication. |
| `sessions.current()` | Return the current account subject, or none. |
| `sessions.revoke()` | Sign out the current session. |
| `sessions.revoke-all(subject)` | Revoke the account's sessions, for example after an authorized password change. |
| `sessions.form-token()` | Render a forgery-protection token for forms or same-site API requests; creates an anonymous session if needed. |
| `sessions.allow(action, max, window-seconds)` | Apply an attempt limit for the current visitor/action; handle false with an appropriate refusal. |

The host manages cookies and forgery checks; use the hidden `_token` field or `X-CSRF-Token` header for mutations, including login forms. Account creation, authorization, roles, moderation and password reset policy belong to the application. Never log passwords, tokens, addresses, or unnecessary personal data. There is no raw visitor-address API.

### Jobs, optional plugins and background tasks

| Function | Use |
| --- | --- |
| `jobs.call(operation, args-json)` | Immediate, small approved operation; returns JSON text. |
| `jobs.start(operation, args-json, inputs, then)` | Queue a plugin operation with authorized input file slots and an optional completion task. |
| `jobs.start-task(task, payload-json)` | Queue an app task declared in the manifest. |
| `jobs.status(job)` | Retrieve state, optional progress, result JSON, output file IDs and error. |
| `jobs.cancel(job)` | Request cancellation; read final state before claiming it cancelled. |
| `jobs.retry(job)` | Retry an ended job as a new job, not an update to the old ID. |

The selected plugin's operation schema determines argument JSON and file slots. Pass `jobs::Input { slot: "source".into(), file: upload.file.clone() }` for Image/Transcode, not a host path or binary data in JSON. Use only operation IDs and parameters defined by the matching plugin version. Store the application's own submission/job relationship before exposing status, cancel or output routes. Do not treat the job ID as permission.

A completion callback receives `{"job":"<job-id>"}` whether work succeeded, failed or was cancelled. Implement reconciliation idempotently; both polling and callback may observe the result. Never publish a failed/partial output. Use app-owned durable rows for history rather than relying on indefinite host job retention. Poll with modest intervals; progress may be a stage with no percentage. Interrupted running jobs can become `host-restarted`; queued work can resume. Scheduled tasks skip overlapping runs.

A guest cannot enumerate installed plugins or control the operator's plugin manager. It can call declared optional operations and handle `not-approved`, `not-installed`, `disabled`, `incompatible`, `unavailable` and `unknown-operation` as unavailable features. Separate these from `unsupported-input`, resource-limit, job and data errors. Do not use optional errors to grant more permissions or install anything implicitly. Verify installation, version, state and grants through the operator CLI or console. Arti is an operator hosting service, not a guest-callable conversion. Backup is operator-owned; don't invent a guest backup endpoint.

Use the [Playground extension steps](../demos/playground/README.md#add-an-operation) to try new app-callable operations. Confirm the provider manifest, parameter and result schemas, caller kind, version range and file slots first. A missing plugin at initial approval can surface as `not-approved` because the grant check runs first. Keep development contracts labelled and stress runs manual. Never expose arbitrary operation names, arguments or raw diagnostics to a visitor.

### Assets, settings and logs

| Function | Use |
| --- | --- |
| `assets.read(path)` | Read a packaged private file relative to `assets/`. |
| `settings.get(name)` | Read an operator setting as JSON. |
| `settings.secret(name)` | Read a declared secret value; never expose it in page HTML or logs. |
| `log.write(level, message)` | Bounded application log; use concise non-sensitive diagnostics. |

Each handler/task uses a fresh guest instance. Persist state through SQLite or approved files, not global memory. The guest has restricted WASI: clocks/random and bounded logging are supported; no ambient filesystem, networking, host environment, external processes or outbound HTTP. WebSockets, SSE, and streaming generated responses are not supported by this runtime yet. Use ordinary HTTP and polling. Keep heavy conversions in native plugins.

## 6. Build, inspect, activate and try on a disposable instance

From the engine repository, with the Notes guest built as above, set `TRIAL` to a **new absolute, private directory** (on Connor's Mac, under the approved repository-specific scratch root). Use a verified engine binary and two unused loopback ports. Never use an existing operator's `rusthost-data` folder.

```sh
set -e
umask 077
mkdir "${TRIAL:?Set TRIAL to a new absolute directory}"
engine="$PWD/target/release/rusthost-engine"
"$engine" --version
cp -R tests/fixtures/notes/app "$TRIAL/app"
mkdir "$TRIAL/app/handlers"
cp target/apps/wasm32-wasip2/release/notes.wasm "$TRIAL/app/handlers/app.wasm"

"$engine" --data-dir "$TRIAL/tools" package validate "$TRIAL/app"
"$engine" --data-dir "$TRIAL/tools" package build "$TRIAL/app" --out "$TRIAL/dist"
archive="$TRIAL/dist/notes-0.1.0.rha"
"$engine" --data-dir "$TRIAL/tools" package inspect "$archive"
shasum -a 256 "$archive"

mkdir "$TRIAL/data" "$TRIAL/data/site"
cat >"$TRIAL/data/settings.toml" <<'TOML'
[server]
bind = "127.0.0.1"
port = 31153
auto_port_fallback = false
open_browser_on_start = false
[admin]
bind = "127.0.0.1"
port = 31154
[site]
[logging]
[console]
[identity]
TOML
"$engine" --data-dir "$TRIAL/data" package validate "$archive"
"$engine" --data-dir "$TRIAL/data" app install "$archive" --without thing
"$engine" --data-dir "$TRIAL/data" app status
"$engine" --data-dir "$TRIAL/data" --headless
```

Review the expected identity, origin, digest, declared capabilities and optional grants before confirming the install. This example deliberately declines the Notes test plugin. Use the same data directory for all actions. App traffic is on `http://127.0.0.1:31153/`; operator admin uses port 31154 and different credentials. Use synthetic accounts and files. Stop the engine with Ctrl+C. For an automated report, use the read-only CLI command `app status --json` and a second terminal to query status, and check the actual HTTP response, not just process existence.

For unpacked development, copy the compiled app folder into a fresh, stopped site's empty `site/`, invoke `app approve`, review the grants, verify active status, then start. Never start an unapproved dynamic folder as a static site: its contents may be public. Do not use `--serve` for a server-side RHA; that is one-shot static hosting. Reload unpacked code as documented. For a packaged install use a separately built, reviewed update; do not edit its private installed handler or migration.

### Operator CLI quick reference

| Task | Command (prepend `rusthost-engine --data-dir <private-data>`) |
| --- | --- |
| Validate compiled folder/package | `package validate <folder-or-file>` |
| Build finished RHA | `package build <folder> --out <other-folder>` |
| Show package and requested permissions | `package inspect <file-or-folder>` |
| Install/review application | `app install <file.rha>` |
| View active app / review optional grant | `app status`, `app approve --with <name>`, `app approve --without <name>` |
| Read/set app settings | `app settings`, `app settings --set <key>=<value>` |
| Update / explicit downgrade | `app update <file.rha>`, `app downgrade <file.rha>` |
| Review installed plugins | `plugin list`, `plugin show <id>`, `plugin settings <id>` |
| Check official catalogue at operator request | `plugin check-updates --source official`, `plugin available` |
| Install compatible official plugin | `plugin install <id> --source official` |
| Manage approved plugin | `plugin enable <id>`, `plugin disable <id>` |
| Exercise a real operator-only/plugin operation | `plugin call <operation> --args <json> --input <slot>=<file> --out <folder>` |
| Operator jobs | `job list`, `job cancel <number>`, `job retry <number>` |

Inspect packages and verify trusted origin/checksums before installation. Install plugins only when explicitly authorized; for offline development use a verified target-specific local package and the [offline workflow](../tests/fixtures/README.md#offline-development-packages). Operator job numbers are not guest job IDs. Destructive management and settings/secret actions require their normal authorization. Never automate around an approval or use actual service credentials.

## 7. Acceptance checklist for agents

Select the checks relevant to the app; do not generate an exhaustive test matrix for a simple site.

- Confirm the intended engine build/version, current WIT, dependency manifests, compilation target, package validation, and distinct app and admin ports. Use the existing working examples and synthetic data.
- On a fresh instance, inspect/install the package, approve only intended capabilities, check active app status, visit the real routes and use the actual UI. A compile or successful package does not prove a working app.
- Exercise normal user operations: create, read, edit and delete relevant records; check persistence after a normal restart. For private content verify a second synthetic account cannot access the first account's records/files/jobs. Confirm account switching and useful errors.
- If plugins are involved, first run the app with none installed (all intended optional features should be unavailable without breaking the rest). Then install/enable the compatible authorized plugin, review grants, submit a representative file, observe real progress and output. Verify absent/declined/disabled plugin behavior, cancel/failure and successful result download. For service/operator-only plugins, check them through CLI/admin separately, never through a fictional guest call.
- If updating an application, use a real compatible newer package and check that existing app data persists. Never edit live private files to make an acceptance check pass.
- Use focused formatting, compilation and relevant existing checks. Add a permanent test only for a distinct meaningful contract or regression. For core/app host changes use [the existing guest integration suite](../CONTRIBUTING.md#validate-changes). Do not run unrelated builds, benchmarks, CI retries or invent project-wide policies.
- Report the exact archive SHA-256, app ID/version, target host revision, implemented features, actual checks and separately unverified constraints. Keep requested deliverables in the intended location and clean disposable test data after the engine has stopped.

## 8. Distribute and maintain

Publish the compiled, portable `.rha`, SHA-256, minimum compatible engine/API and a list of required/optional plugin versions with your application's release. Native plugins are separate packages per platform; use their official release/approval flow. No compiler, SDK, source checkout or media tools are required on an operator's machine to run a completed compatible RHA. An app-specific distribution may bundle a verified engine binary, its RHA and verified native plugin packages for one OS/architecture; keep them separate inside the distribution and use ordinary install/review, not a second platform implementation.

The [operations guide](operations.md#activation-and-operation) covers maintenance and recovery. The current engine alpha has no promise of legacy application or plugin compatibility. Preserve app identity, keep private data outside the public tree, use explicit version and migration decisions and follow the actual contract rather than assuming a roadmap item is implemented.

### Optional release catalogue

Put these optional fields at the top level of `app.toml`, before the first table.

```toml
update_source = "example/notes"
readiness = "check-startup" # dynamic apps only
```

For GitHub, put `catalogue/catalogue.json` on the default branch of `example/notes` and publish each archive at a URL such as `https://github.com/example/notes/releases/download/v0.2.0/notes.rha`. For a hosted catalogue use `update_source = "https://downloads.example.org/notes/catalogue.json"` instead. Keep archives on the same HTTPS origin. Use simple filenames without credentials, query strings or fragments.

For example, the hosted catalogue for an application with ID `notes` could contain the following entry. Replace the illustrative byte count and digest with the output of `wc -c < notes.rha` and `shasum -a 256 notes.rha` on the final archive.

```json
{
  "id": "notes",
  "releases": [{
    "version": "0.2.0",
    "engine": "=2.0.0-alpha.1",
    "api": "^1.0",
    "notes": "Adds an archive view.",
    "url": "https://downloads.example.org/notes/0.2.0/notes.rha",
    "size": 12345,
    "sha256": "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
  }]
}
```

Keep the JSON within 512 KiB. List each version once. Use SemVer requirements for the engine and application API, including an explicit prerelease when targeting an alpha engine. Release notes are optional plain text. RustHost selects the highest stable version within both ranges and the host package size limit. Only a newer version can be downloaded for review. Keep the same ID, publisher and source across releases. A checksum from the catalogue verifies the transfer. Publisher authentication still requires a signature.

### Application startup check

RustHost validates the public files and instantiates a dynamic component under its normal resource limits with a five-second ceiling for the guest check. With `readiness` set, handle a private request through the existing request export. Match method `CHECK` and the configured route selector, for example `check-startup`. The path, parameters, query and headers are empty. There is no readable body, visitor or application service access. Check internal initialization and return a 2xx response. Do not register a public route for this check or depend on settings, SQLite, files, jobs or plugins in it.

The check runs after migrations. An error, trap, timeout or other response status fails activation. RustHost keeps normal requests, queued work and schedules closed until the deployment is committed. Without a selector the guest check ends after instantiation. Static packages need no selector.
