# Build a RustHost application (.rha)

Build **Shelf**, a book lookup with a static home page and a SQLite-backed route, and package it as `shelf-0.1.0.rha`. It needs no plugins. This guide targets the private Engine 2.0.0-alpha.1 on `rusthost-engine-alpha-1`. Use the engine and [WIT contract](../wit/app.wit) from the same revision. The separate v1.2.1 host cannot run this application.

[Choose a mode](#choose-a-mode) · [Build Shelf](#build-shelf) · [Run locally](#install-and-run-locally) · [Guest API](#guest-api) · [Plugins](#optional-plugins-and-jobs) · [Update and recover](#update-and-recover) · [Acceptance](#acceptance-and-handoff)

## Choose a mode

| What the site needs | What to build | How to run it |
| --- | --- | --- |
| Files and browser code only, including WebGPU or browser Wasm | An ordinary directory with `index.html` and assets | Put files directly in the default `rusthost-data/site/` or use `rusthost-engine --serve ./first-site`. No manifest, guest, database or GPU plugin required. |
| Server routes, private state or host operations during development | An unpacked application with `app.toml`, `public/` and a compiled handler | Put its contents in an empty, stopped instance's `site/` and [approve before starting](#unpacked-development). |
| A portable install, review and managed updates | Package that same compiled folder as one `.rha`. For a static package, use just `public/` and an `app.toml` with `format`, `id`, `name` and `version`. | Inspect and install into a dedicated instance. One instance hosts at most one application. |

**An unactivated site is public.** Merely adding `app.toml` leaves the site in static mode. Never use `--serve` on the project or compiled app directory. Once activated, the host exposes routes and `public/` only. Plugins (`.rhp`) are separately installed providers. An app uses the same approved operations for native and [portable providers](rhp-agent-guide.md).

### From a description to a design

For each user action, write down the method and path, who may perform it, the inputs and limits, the data read or changed, and the expected response. Map each server requirement to a [WIT import](../wit/app.wit) or an actual app-callable plugin operation. Keep roles, ownership checks, registration and recovery policy in the app. If a requirement has no matching interface, flag that gap before promising the feature.

| Example action | Route and authority | Observable result |
| --- | --- | --- |
| Browse Shelf | Public `GET /`, static file | A link to a book |
| Look up a book | Public `GET /books/{id}`, one bound SQLite lookup | Title as plain text, 400 for malformed IDs, 404 for absent books |
| Download a private attachment in [Notes](https://github.com/csd113/RustHost-Apps/blob/main/notes/README.md) | `GET /notes/{id}/file`, session subject and matching owner row, files grant | Only the owner receives the file |

For a coding agent, use a brief like this and fill in the brackets.

> Read `docs/rha-agent-guide.md` and the matching `wit/app.wit`. Build [description] for [users and visibility]. Deliver [static files, unpacked app or .rha] under [destination]. Use [approved identity and version] and [allowed dependencies]. Plan routes, permissions, persistence and failure behavior. Implement the smallest complete user flow, verify it locally with synthetic data, and report the commands, outputs and anything unverified. Keep operator decisions explicit. Do not change the engine contract or publish anything.

## Build Shelf

### Prepare the tools and folders

Use a macOS or Linux shell at the RustHost checkout root. Keep the same working directory and shell variables throughout. You need a native engine for this revision, [native build tools](../CONTRIBUTING.md#build-from-source) if building it, rustup, the [pinned Rust toolchain](../rust-toolchain.toml) and its `wasm32-wasip2` target. The operator running the finished archive needs only a compatible engine and any required providers.

The demonstrated guest is a Rust 2024 `cdylib` with [wit-bindgen as used in Notes](https://github.com/csd113/RustHost-Apps/blob/main/notes/Cargo.toml). Wasmtime loads a **WebAssembly component** implementing package `rusthost:app@1.0.0`, world `app` or `app-with-tasks`. A core Wasm module, native program or source script cannot serve as the handler. C/C++, TinyGo and TypeScript via JavaScript componentization are candidates for tooling, as are Go, JavaScript, Python, C# and Blood. Verify generated bindings, allowed imports, validation and execution before choosing another toolchain. There is no guest JavaScript interpreter here.

If you need a debug binary, run `cargo build --locked --bin rusthost-engine`. For a release build, adjust `engine` below to point at `target/release/rusthost-engine`. If needed, run `rustup target add wasm32-wasip2`. Compare the binary's commit with the checkout. Choose a **new private directory** outside the checkout for `TRIAL`.

```sh
set -e
umask 077
engine="$PWD/target/debug/rusthost-engine"
"$engine" --version
git rev-parse HEAD
TRIAL="$HOME/Downloads/GitHub/codex-scratch/RustHost/shelf-trial"
mkdir -p "$(dirname "$TRIAL")"
mkdir "$TRIAL"
project="$TRIAL/shelf"
app="$project/app"
mkdir -p "$project/src" "$project/wit" "$app/public" "$app/handlers" "$app/migrations"
cp wit/app.wit "$project/wit/app.wit"
```

If `mkdir "$TRIAL"` fails, stop and choose a fresh path. For a real project, retain your source and lockfile separately from disposable instance data. Save the following files relative to `$project`.

```text
shelf/
  Cargo.toml
  Cargo.lock                   generated by Cargo
  src/lib.rs
  wit/app.wit                  copied from this engine
  app/                         only this directory goes into the builder
    app.toml
    public/index.html
    migrations/0001_init.sql
    handlers/app.wasm          copied after compilation
```

### Define the application

**`Cargo.toml`** builds the guest independently of the native workspace.

```toml
[workspace]

[package]
name = "shelf"
version = "0.1.0"
edition = "2024"
publish = false

[lib]
crate-type = ["cdylib"]

[dependencies]
wit-bindgen = "=0.64.1"

[profile.release]
opt-level = "s"
lto = true
strip = true
codegen-units = 1
```

**`app/app.toml`** defines what RustHost installs. The application version comes from this file. The package format, host API and application database schema are independent numbers.

```toml
format = 1
id = "shelf"
name = "Shelf"
version = "0.1.0"

[runtime]
type = "wasm"
api = "1.0"
module = "handlers/app.wasm"

[[routes]]
name = "book"
path = "/books/{id}"
methods = ["GET"]

[database]
provider = "sqlite"
schema = 1
```

**`app/public/index.html`** is served at `/`. URLs omit the `public/` prefix.

```html
<!doctype html>
<html lang="en">
<meta charset="utf-8">
<title>Shelf</title>
<h1>Shelf</h1>
<a href="/books/1">Look up book 1</a>
</html>
```

**`app/migrations/0001_init.sql`** initializes synthetic data during activation. RustHost manages the migration transaction.

```sql
CREATE TABLE books (id INTEGER PRIMARY KEY, title TEXT NOT NULL) STRICT;
INSERT INTO books (id, title) VALUES (1, 'The Wind in the Willows');
```

**`src/lib.rs`** exports the handler. Dispatch on the manifest route name. Read the decoded parameter, validate it and bind it as a typed value. Returning plain text keeps the title out of HTML markup.

```rust
mod bindings {
    wit_bindgen::generate!({
        world: "app",
        path: "wit",
        pub_export_macro: true,
    });
}

use bindings::{
    Guest,
    rusthost::app::{
        database::{self, Value},
        http::{Content, Request, Response},
        types::{Error, Field},
    },
};

struct Shelf;
bindings::export!(Shelf with_types_in bindings);

fn plain(status: u16, text: &str) -> Response {
    Response {
        status,
        headers: vec![Field {
            name: "content-type".into(),
            value: "text/plain; charset=utf-8".into(),
        }],
        content: Content::Bytes(text.as_bytes().to_vec()),
    }
}

impl Guest for Shelf {
    fn handle(request: Request) -> Result<Response, Error> {
        if request.route != "book" {
            return Ok(plain(404, "Unknown route"));
        }
        let id = request.params.iter()
            .find(|field| field.name == "id")
            .and_then(|field| field.value.parse::<i64>().ok())
            .filter(|id| *id > 0);
        let Some(id) = id else {
            return Ok(plain(400, "Use a positive book number"));
        };
        let found = database::query(
            "SELECT title FROM books WHERE id = ?1",
            &[Value::Integer(id)],
        )?;
        Ok(match found.rows.first().map(Vec::as_slice) {
            Some([Value::Text(title)]) => plain(200, title),
            None => plain(404, "Book not found"),
            Some(_) => plain(500, "Unexpected book data"),
        })
    }
}
```

### Compile, validate and package

Generate the lockfile once for this new crate. Keep it for subsequent `--locked` builds. Cargo may need to fetch dependencies on the first build. RustHost's package commands work offline.

```sh
cargo generate-lockfile --manifest-path "$project/Cargo.toml"
cargo build --locked --release --target wasm32-wasip2 \
  --manifest-path "$project/Cargo.toml" --target-dir "$PWD/target/apps"
cp target/apps/wasm32-wasip2/release/shelf.wasm "$app/handlers/app.wasm"

"$engine" --data-dir "$TRIAL/tools" package validate "$app"
"$engine" --data-dir "$TRIAL/tools" package build "$app" --out "$TRIAL/dist"
archive="$TRIAL/dist/shelf-0.1.0.rha"
"$engine" --data-dir "$TRIAL/tools" package inspect "$archive"
shasum -a 256 "$archive"
```

Expect `shelf`, version `0.1.0`, the Wasm handler, `GET /books/{id}`, schema 1 and a database request. No plugin or task should appear. `package inspect` and `package validate` [share the same command](../src/cli/commands.rs). Both accept a compiled folder or archive and [check the component](../src/management/packages.rs). They cannot prove that SQL runs or a route works.

The [builder](../crates/rusthost-package/src/app/build.rs) writes an unsigned `<id>-<version>.rha` with `package.sums`. It never runs Cargo. Keep output outside the input tree and preserve earlier builds you need. The package digest covers the checksum list. The SHA-256 above covers the transferred archive. Neither authenticates an unsigned publisher.

## Install and run locally

Use two free loopback ports. Keep the instance separate from the source, build output and any real data. The following settings apply only to this new trial. If you change ports, change the URLs below too. Both installation and unpacked development start with this setup.

```sh
data="$TRIAL/data"
mkdir "$data" "$data/site"
cat >"$data/settings.toml" <<'TOML'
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
```

For an [unpacked trial](#unpacked-development), skip the package installation below. For a package, validate it under the instance's limits. Install only into an empty site or one containing just the untouched starter page. Before confirming, compare the unsigned local origin, package digest, routes, migration and grant with the inspected archive.

```sh
"$engine" --data-dir "$data" package validate "$archive"
"$engine" --data-dir "$data" app install "$archive"
"$engine" --data-dir "$data" app status
```

Look for `Site: active`, `Application: shelf 0.1.0`, `Approved: database` and `Database schema: 1`. If any differ, check [activation and recovery](#update-and-recover) before starting. Use the same `--data-dir` for management and startup. The following runs the server in the foreground without the interactive dashboard. There is no separate `app start` step.

```sh
"$engine" --data-dir "$data" --headless
```

Open [Shelf](http://127.0.0.1:31153/) and follow the link, or use another terminal.

```sh
curl -i http://127.0.0.1:31153/
curl -i http://127.0.0.1:31153/books/1
curl -i http://127.0.0.1:31153/books/2
curl -i http://127.0.0.1:31153/books/no
```

Expect 200 with the index, 200 with `The Wind in the Willows`, 404 with `Book not found` and 400 with `Use a positive book number`. Port 31154 is for [operator administration](operations.md#administration-page). Stop with Ctrl+C. Restart with the same `--headless` command and confirm the book still loads.

### Unpacked development

With the [trial settings](#install-and-run-locally) and an empty, stopped instance, copy the compiled contents, including the manifest directly under `site/`. Skip this section if you already installed the package.

```sh
cp -R "$app/." "$data/site/"
"$engine" --data-dir "$data" app approve
"$engine" --data-dir "$data" app status
```

After confirming activation, use the same `--headless` command and HTTP checks above. Recompile and copy changed files, then restart or reload with `R` in the console. Review new grants. Cancelling an unpacked app can make the entire folder public again. Preserve private files outside the served directory before switching back to static hosting. For an installed package, use [a reviewed update](#update-and-recover).

## Guest API

The [manifest parser](../crates/rusthost-package/src/manifest/app.rs), [package layout checks](../crates/rusthost-package/src/app/mod.rs), [WIT](../wit/app.wit) and [host implementation](../src/app/runtime/host.rs) define the working interface. The [platform specification](architecture/application-and-plugin-platform.md#5-applications) also includes future work. Generate Rust bindings from WIT as Shelf does. The native plugin SDK is for writing providers.

### Manifest and routes

- Use a stable [ID](../crates/rusthost-package/src/id.rs) of 3–64 lowercase ASCII letters, digits and single internal hyphens, starting with a letter. Reserved names are rejected. Use SemVer for `version`. Put optional `description`, `license`, `homepage`, `settings`, [`update_source`](#optional-release-catalogue) and [`readiness`](#application-startup-check) **before** any TOML table.
- Keep `[runtime]` for dynamic apps. Its `module` must name the actual component under `handlers/`. The optional `[public]` table accepts `index` (default `"index.html"`), `not_found` relative to `public/` and `spa` (default false). Include the named error page and any SPA index.
- Each `[[routes]]` needs a unique name, absolute path and nonempty method list. Names and parameter names allow 1–64 lowercase ASCII letters, digits, hyphens or underscores. [Routing](../crates/rusthost-package/src/manifest/routes.rs) prefers literal segments, then `{id}` for one nonempty segment, then a final `{path...}` for one or more nonempty segments. Ambiguous overlaps for the same method fail validation.
- List `GET`, `POST`, `PUT`, `PATCH` or `DELETE`. Core matches HEAD via GET, handles OPTIONS and reserves `/health` and `/ready`. The latter report engine health only. Keep default forgery protection. `cross_origin = true` opts that route out of the host's origin check.
- The body limit defaults to 1 MiB. Set `max_body` per route, allowing for multipart overhead. The lower of that value and the operator's upload limit applies. See [runtime limits](operations.md#activation-and-operation).
- The other package directories are `assets/` for private read-only resources and `schemas/` for settings definitions. Root `README.md` and `LICENSE` are allowed. Keep source, builds, native executables, databases, user uploads and credentials out of the package. Anyone holding the archive can read its contents.

### Request and response

Each request or task gets a fresh guest instance. The [restricted WASI environment](../src/app/runtime/wasi.rs) provides clocks, a hash seed and bounded log output, with no ambient files, environment, subprocesses, sockets or outbound HTTP. Use ordinary requests and polling. This runtime has no WebSocket, SSE or generated response streaming API.

Below, names use the generated Rust spelling under `bindings::rusthost::app`. WIT hyphens become underscores. Except for `log::write`, fallible imports return `Result<T, types::Error>`. The tables show the successful value. `Error` has `code: String`, `message: String` and `retryable: bool`. Branch on the code. Return expected client errors as `Ok(Response { ... })`. An unhandled `Err` becomes a host failure and can put its message in the app log. Keep diagnostics free of private data.

| Rust type or call | Contract |
| --- | --- |
| `http::Request` | `route`, `method` and `path` are strings. Path excludes the query. `params` contains decoded captures. `params`, `query` and `headers` are each `Vec<Field>`, where `Field` holds string `name` and `value`. Also `https: bool` and a `body` resource. No host cookies or visitor address API. |
| `request.body.read(65536)?` | `Vec<u8>`. Read bounded chunks with a positive `u32` until empty, enforcing a total limit. |
| `request.body.form()?` | Use once **instead of** raw reads for URL-encoded or multipart data. `Form { fields: Vec<Field>, files: Vec<Upload> }`. Validate required fields and reject ambiguous duplicates. |
| `http::Upload` | String fields `field`, `file_name`, `media_type`, `file` and `size: u64`. Only `file` identifies the host object. Treat names and claimed types as untrusted. |
| `http::Response` | `status: u16`, `headers: Vec<Field>`, and `content` as `Content::Empty`, `Content::Bytes(Vec<u8>)` or `Content::File(String)`. Set an appropriate content type. Let RustHost handle connection headers, lengths and file ranges. |

See [request handling](../src/app/web/requests.rs) and [Playground's form and output checks](https://github.com/csd113/RustHost-Apps/blob/main/playground/src/playground.rs). Escape untrusted HTML and serialize structured data. Only return a file after checking the caller's access to the associated record.

### Private state and SQLite

Under the selected data directory, RustHost owns `site/` and [`app-data/<id>/`](../src/app/data.rs). The latter holds `owner.toml`, `database.sqlite`, `files/`, `settings.toml` and `secrets.toml` as needed. Guests use imports, never these paths. Keep mutable state out of globals. Sessions and jobs can use host storage without granting the app access to SQL.

`[database]` implies a required `database` grant unless explicitly listed. Use `provider = "sqlite"` and set `schema` to the highest migration number. Supply four-digit files like `0001_init.sql` in order from 1, without gaps or duplicates. Pending SQL needs the grant. Keep the unpublished baseline simple. For an approved change to a deployed schema, append a numbered migration and preserve applied SQL. RustHost [checks and applies migrations](../src/app/database/migrations.rs) before admitting traffic.

| Call | Success value and use |
| --- | --- |
| `database::query(sql, params)` | Read-only `Rows { columns: Vec<String>, rows: Vec<Vec<Value>> }`. Pass `&str` and `&[Value]`. |
| `database::execute(sql, params)` | Changed row count as `u64`. |
| `database::begin()` | One `Transaction` resource. Use `tx.query(sql, params)` for rows including `INSERT … RETURNING`, or `tx.execute(sql, params)` for a count. |
| `tx.keep_file(&upload.file)`, `tx.commit()` | Each returns `()` on success. A retained upload and its row commit together. Dropping an uncommitted transaction rolls it back. |
| `files::keep(&upload.file)`, `files::delete(&file_id)` | Each returns `()`. Retain a standalone upload or retire an unreferenced file. |

Bind `Value::Null`, `Integer(i64)`, `Real(f64)`, `Text(String)` or `Blob(Vec<u8>)`. Page large queries and include the owner in private reads **and** writes. SQLite uses WAL and foreign keys. The [SQL guard](../src/app/database/guard.rs) protects `_rusthost_` objects and restricts pragmas, attached databases and extensions. Verify any FTS5 schema through actual migrations and queries.

**Protect child rows during migrations.** RustHost keeps foreign keys enabled. In SQLite, [dropping a table](https://www.sqlite.org/lang_droptable.html) can trigger [`ON DELETE CASCADE`](https://www.sqlite.org/foreignkeys.html#fk_actions). Rebuilding a parent table by copying it, dropping it and renaming the copy can erase its children even when the migration commits successfully.

Prefer an in-place change such as `ALTER TABLE … ADD COLUMN`. If you must rebuild, create replacement parent and child tables with the new foreign keys pointing to the replacement parent. Copy parents first and children second, preserving IDs. Include every dependent table, then drop the old tables from children to parents and rename the replacements. Recreate indexes and triggers. Test on a disposable database with populated relationships and compare the IDs, row counts and associations before and after the migration.

### Accounts, sessions and uploads

The following are **extensions**, separate from Shelf. Declare each capability you use. The [Notes manifest](https://github.com/csd113/RustHost-Apps/blob/main/notes/app/app.toml) has the matching routes and [migration](https://github.com/csd113/RustHost-Apps/blob/main/notes/app/migrations/0001_init.sql).

```toml
[[routes]]
name = "notes"
path = "/notes"
methods = ["GET", "POST"]
max_body = "20 MiB"

[[capabilities]]
name = "sessions"
required = true
reason = "Restrict notes to their owners"

[[capabilities]]
name = "files"
required = true
reason = "Store private attachments"
```

Use `sessions` from the generated bindings. [Notes](https://github.com/csd113/RustHost-Apps/blob/main/notes/src/lib.rs) shows registration, login, sign-out and owner-scoped queries.

| Call | Success value and use |
| --- | --- |
| `sessions::allow("sign-in", 10, 900)` | `bool`. Count an attempt for this visitor and action, with a `u32` maximum and window in seconds. Return 429 on refusal. |
| `sessions::hash_password(password)` | A hash string to store on registration. Never store the password. |
| `sessions::verify_password(password, hash)` | `bool`. Authenticate against the stored hash. Give a generic refusal on failure. |
| `sessions::create(&id.to_string())` | `()`. Use a stable account subject after successful authentication. The host adds the cookie. |
| `sessions::current()` | `Option<String>`. Require a valid subject on every protected route and check the account's right to act. |
| `sessions::revoke()`, `sessions::revoke_all(subject)` | `()`. Sign out this session or end all sessions of an authorized subject. |
| `sessions::form_token()` | Token string for a hidden `_token` form field or `X-CSRF-Token` request header. Can create an anonymous session. |

Include the token on mutations, including login. The host [checks origin and token](../src/app/web/sessions.rs) and strips the reserved form field before returning the form. The app owns account policy, role checks and password recovery. Operator accounts are separate.

For example, inside a handler returning `Result<Response, Error>`, after authenticating `owner: i64` and validating `text: &str` and one `upload: &Upload` from `request.body.form()?`, the Notes schema supports this write.

```rust
let tx = database::begin()?;
tx.keep_file(&upload.file)?;
tx.execute(
    "INSERT INTO notes (owner, text, file, file_name) VALUES (?1, ?2, ?3, ?4)",
    &[
        Value::Integer(owner),
        Value::Text(text.to_owned()),
        Value::Text(upload.file.clone()),
        Value::Text(upload.file_name.clone()),
    ],
)?;
tx.commit()?;
```

Read the body before opening a transaction. Finish the transaction before starting a job or another writer. Temporary uploads disappear unless kept or accepted as queued job inputs. Files are immutable. Store the opaque ID with its owner and arrange cleanup for abandoned inputs and outputs. See [Notes' retirement and retry logic](https://github.com/csd113/RustHost-Apps/blob/main/notes/src/copies.rs).

### Assets, settings and logging

- `assets::read("page.html")?` returns bytes from `assets/page.html`. See [Notes' template](https://github.com/csd113/RustHost-Apps/blob/main/notes/app/assets/page.html).
- Set top-level `settings = "schemas/settings.json"` and supply a [settings schema](https://github.com/csd113/RustHost-Apps/blob/main/notes/app/schemas/settings.json). `settings::get("open_registration")?` returns JSON text. `settings::secret(name)?` returns a declared secret string. Only the operator supplies secrets. Never package, display or log them.
- `log::write(log::Level::Info, "Cleanup complete")` returns directly. Levels are `Debug`, `Info`, `Warn` and `Error`. Output is bounded and goes to `runtime/logs/app.log`.

## Optional plugins and jobs

### Declare a specific operation

Start with the provider's `plugin.toml` and argument and result schemas for the target version. Check that `callers` includes `"app"`, the operation kind, and the file slots and media types. Each `[[plugins]]` entry needs a unique provider ID, compatible version range, nonempty list of its operations, `required` and a reason. An optional `publisher` can pin the provider. Use the [plugin repository](https://github.com/csd113/RustHost-Plugins) for provider details.

Here is a subset of [Playground's manifest](https://github.com/csd113/RustHost-Apps/blob/main/playground/app/app.toml) for a video feature. It also needs the `files` grant above for input and output. Use the sessions grant for owner checks. The app's database can track each submission.

```toml
[[routes]]
name = "run"
path = "/runs"
methods = ["POST"]
max_body = "17 MiB"

[[plugins]]
id = "rusthost-transcode"
version = "^0.1"
operations = ["rusthost-transcode.video"]
required = false
reason = "Offer a WebM copy of an uploaded video"
```

**Discovery belongs to the operator.** The guest cannot list, install or enable providers. A requested range or successful past call cannot establish today's installed version. For an instance with the above app, use these commands to inspect the host and, after a compatible trusted provider is enabled, review access.

```sh
"$engine" --data-dir "$data" plugin list
"$engine" --data-dir "$data" plugin show rusthost-transcode
"$engine" --data-dir "$data" app status
"$engine" --data-dir "$data" app approve --with plugin:rusthost-transcode
```

To decline, use `--without plugin:rusthost-transcode` on installation or approval. Use `capability:files` to identify a capability if names collide. Plain `app approve` makes a fresh decision about available optional requests. Explicit `--with` preserves other declines. See [reviewing plugin access](operations.md#reviewing-plugin-access). Required dependencies block approval when missing. Losing one can close the whole site with 503. Keep mandatory protections required.

### Call from a guest

Use `bindings::rusthost::app::jobs`. For an immediate request, [Notes](https://github.com/csd113/RustHost-Apps/blob/main/notes/app/app.toml) declares the [test provider](../tests/fixtures/thing/plugin.toml) and calls `jobs::call("thing.bops", r#"{"count":3}"#)?`. This returns JSON text. Parse it and expose only expected values. The fixture is for local development.

For a queued job, adapt the [Playground presets](https://github.com/csd113/RustHost-Apps/blob/main/playground/src/operations.json) and [submission flow](https://github.com/csd113/RustHost-Apps/blob/main/playground/src/storage.rs). The following helper returns the opaque job ID. Call it only after checking the submitting user's rights, form field, file count and size. Use a fixed operation and preset. Do not forward arbitrary browser-supplied operation IDs or paths.

```rust
use bindings::rusthost::app::{http::Upload, jobs};

fn start_webm(upload: &Upload) -> Result<String, Error> {
    let input = jobs::Input {
        slot: "source".into(),
        file: upload.file.clone(),
    };
    jobs::start(
        "rusthost-transcode.video",
        r#"{"profile":"webm-vp9"}"#,
        &[input],
        None,
    )
}
```

1. Reserve an application row for the owner and commit before calling `start_webm`. Handle admission errors immediately. Record the returned job ID against that row and return an application reference, for example with HTTP 202. Reconcile registration failures and jobs that finish before registration. [Notes](https://github.com/csd113/RustHost-Apps/blob/main/notes/src/copies.rs) handles this race.
2. Look up the caller's row before polling, cancelling, retrying or downloading. `jobs::status(&job)?` returns `JobStatus` with `state`, optional `progress`, optional `result_json`, `outputs` and optional `error`. `State` is `Queued`, `Running`, `Succeeded`, `Failed` or `Cancelled`. Poll at modest intervals. Show the stage when available. `fraction: Option<f64>` can be absent.
3. On success, validate the result against the selected operation. For this preset expect one `media` output of type `video/webm`. Each `Output` holds string `slot`, `file`, `media_type` and `size: u64`. Associate the file with its owner before offering `Content::File(output.file.clone())`. Publish no partial output.
4. `jobs::cancel(&job)?` returns `()`. Check the terminal state. `jobs::retry(&job)?` returns a new job ID for an ended job. Keep separate attempts and durable application history. The host retains a bounded job history. Waiting work can resume after restart and interrupted running jobs can fail with `host-restarted`.

### Handle missing providers and other failures

Check both immediate `Err(error)` and the terminal `JobStatus.error`. [The host checks the grant first](../src/plugins/calls/application.rs). A plugin absent at initial approval can therefore yield `not-approved`. Map [error codes](../crates/rusthost-plugin/src/protocol.rs) to safe explanations for the affected feature, as in [Notes](https://github.com/csd113/RustHost-Apps/blob/main/notes/src/lib.rs).

| Observed code or state | App response |
| --- | --- |
| `not-approved`, `not-installed`, `disabled`, `incompatible`, `unavailable`, `unknown-operation` | Keep unrelated features usable. Explain that conversion is unavailable and retain access to the authorized original. Have the operator check provider, version, operation and grants. |
| `unsupported-input`, `invalid-arguments` | Explain supported input to the user. Check the preset, operation kind and slot names for integration errors. |
| `queue-full`, `limit-exceeded` | Explain capacity or size limits. Avoid automatic resubmission. Consider `retryable` and whether repeating the action is safe. |
| `timed-out`, `plugin-crashed`, cancellation, missing or malformed result | Record the outcome, reconcile files and offer only appropriate recovery actions. Do not disclose host messages or treat an unknown outcome as success. |

[Playground](https://github.com/csd113/RustHost-Apps/blob/main/playground/README.md) is a private loopback debugger for Image, Transcode and the **development contracts** for Documents and Search. These examples establish no release availability. Arti and Backup are operator concerns with no guest API. Check the actual provider before promising any integration. For a fuller app see [Media Workshop](https://github.com/csd113/RustHost-Apps/blob/main/media-workshop/README.md) or [Postboard](https://github.com/csd113/RustHost-Apps/blob/main/rustpost-demo/README.md).

### Background tasks

Use world `app-with-tasks` when declaring tasks. That adds `fn run_task(name: String, payload_json: String) -> Result<(), Error>` to the same `Guest` implementation as `handle`. See the [Playground entry point](https://github.com/csd113/RustHost-Apps/blob/main/playground/src/lib.rs), [exports](https://github.com/csd113/RustHost-Apps/blob/main/playground/src/playground.rs) and [task handling](https://github.com/csd113/RustHost-Apps/blob/main/playground/src/storage.rs).

```toml
[[tasks]]
name = "finish"

[[tasks]]
name = "cleanup"
every = "5 min"
```

Tasks imply the `tasks` capability unless explicitly listed. Pass `Some("finish")` in place of `None` in `jobs::start` for a completion task. Its JSON payload is `{"job":"<job-id>"}` after success, failure or cancellation. Fetch the actual state and make processing idempotent. A task has no visitor. For independent work, `jobs::start_task("cleanup", "{}")?` returns a job ID. Implement both names and handle their payloads. Scheduled runs skip overlaps.

## Update and recover

For an **authorized** higher version of the same application, rebuild from the reviewed source, keeping the ID, publisher and update source consistent. For example, if your next approved package is `shelf-0.1.1.rha`, use the following commands. Keep the previous archive and a [consistent backup](operations.md#manual-copies) first.

```sh
next="$TRIAL/dist/shelf-0.1.1.rha"
"$engine" --data-dir "$data" package inspect "$next"
"$engine" --data-dir "$data" app update "$next"
"$engine" --data-dir "$data" app status --json
```

Review changed grants, migrations, settings and local edits. Previous optional declines persist on update unless granted explicitly. RustHost drains work, applies pending SQL and checks startup before committing. A brief 503 is possible. Confirm the new version serves real routes with existing data. For a concrete walkthrough see [Notes package replacement](https://github.com/csd113/RustHost-Apps/blob/main/notes/README.md#4-replace-the-package-without-replacing-its-data).

| Symptom | What to do |
| --- | --- |
| Folder rejected or `handler-unusable` | Check that the input root contains `app.toml`, the module path matches the copied component, WIT matches the engine, the world matches the tasks and imports are supported. |
| Installation needs settings | With a running host, a first install can wait ten minutes. Check `app settings`, supply the requested values using the [operator workflow](operations.md#packages), then `app approve`. A new required setting without a default on update must be provided before retrying. |
| Static files visible unexpectedly or app returns 503 | Check `app status`, the selected data directory, activation, required plugins and `runtime/logs/app.log`. Stop serving an unapproved source tree. Repair and review grants before retrying. |
| Activation failed or was interrupted | Keep the entire instance, including `runtime/app/rollback/` and the deployment record, together. Restart with the same data directory. [Recovery](../src/app/lifecycle/switch.rs) restores an uncommitted change or finishes a committed one. Inspect status and logs if blocked. Preserve files set aside under `runtime/app/removed/`. |
| Need the earlier code after a successful update | The temporary snapshot is gone. Only for the same database schema, use a separately confirmed `"$engine" --data-dir "$data" app downgrade "$archive"` with the older archive. RustHost never reverses application SQL. |
| Retiring an app | `app remove shelf` requires operator authorization and keeps private data. Check `app kept-data`. Permanent deletion is separate and irreversible. |

## Acceptance and handoff

- Verify the actual package with a native engine on a fresh private instance. Compare the identity, version, digest, grants and routes. Check real pages and API responses as in [Shelf](#install-and-run-locally). Compilation and `Site: active` alone cannot confirm the user flow.
- For writable apps, create a synthetic record, restart and retrieve it. For private data, use a second synthetic account to verify ownership checks for records, downloads and jobs. For updates, check data and settings after the change.
- For optional operations, first exercise the app without a provider. With an authorized compatible provider, check one representative operation, reported progress, usable output and a relevant failure or cancellation. Keep untested combinations explicit.
- Hand over the source and lockfile, archive path, SHA-256, app ID and version, engine revision, granted capabilities, provider requirements, commands run, observed results and limitations. Stop the trial and keep deliverables outside disposable data. See [existing integration checks](../src/tests/plugins/apps/) and [how the fixtures are built](../CONTRIBUTING.md#validate-changes).
- For authorized distribution, attach the finished `.rha` and archive checksum to the application's own release or trusted host. Include engine/API compatibility and required and optional plugin versions. GitHub's automatic source ZIP cannot be installed. Native providers stay separate. See [offline signing](../crates/rusthost-package/README.md#signing) for publisher verification.

### Optional release catalogue

For a new app that offers [operator-initiated update checks](../src/app/lifecycle/updates.rs), put `update_source` at the top level of `app.toml` before the first table. Omit it for an offline-only package. Choose the source before the first installation.

```toml
update_source = "example/notes"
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

RustHost validates the public files and instantiates a dynamic component under its normal resource limits with a five-second ceiling for the [guest startup check](../src/app/runtime/call.rs). Only add top-level `readiness = "check-startup"` if you also implement that selector in `handle`. Match method `CHECK` and route `check-startup` before normal dispatch. The path, parameters, query and headers are empty. There is no readable body, visitor or application service access. Check internal initialization and return a 2xx response. Do not register a public route for this check or depend on settings, SQLite, files, jobs or plugins in it.

The check runs after migrations. An error, trap, timeout or other response status fails activation. RustHost keeps normal requests, queued work and schedules closed until the deployment is committed. Without a selector the guest check ends after instantiation. Static packages need no selector.
