# Notes: an example application

A small dynamic site for RustHost, written in Rust and compiled to WebAssembly. Visitors create an account, keep private notes and attach a file to each. It exists to show how the parts fit together, not to be run for real users.

It uses routes, forms, an upload, a protected download, the database with a migration, sessions, a scheduled task and, if it is there, one plugin. [The specification](../../docs/architecture/application-and-plugin-platform.md) describes the rules, and [`wit/app.wit`](../../wit/app.wit) every function an application can call.

## Try it

From the root of the RustHost repository. The compiler for WebAssembly is an extra target of the pinned toolchain:

```sh
rustup target add wasm32-wasip2
cargo build --release --target wasm32-wasip2 --manifest-path examples/notes/Cargo.toml --target-dir target/apps
cargo build --locked --release
```

Put the folder and the compiled module together in a new data directory:

```sh
mkdir -p notes-data/site
cp -R examples/notes/app/. notes-data/site/
mkdir -p notes-data/site/handlers
cp target/apps/wasm32-wasip2/release/notes.wasm notes-data/site/handlers/app.wasm
```

Approve it, which shows what it may do and asks, then start RustHost:

```sh
target/release/rusthost-engine app approve --data-dir notes-data
target/release/rusthost-engine --data-dir notes-data
```

Open `http://localhost:8080`. The plugin named in the preview is a test program of this repository. Without it everything works except **Copy in capitals**, which then says so.

Until you approve it, `notes-data/site` is an ordinary static site and all of its files are public. Approving first and starting RustHost afterwards, as above, avoids that.

## What is where

| Path | Contents | Who can read it |
| --- | --- | --- |
| `app/app.toml` | Identity, routes, tasks, and what the application asks for | RustHost |
| `app/public/` | Style sheet | Everybody |
| `app/assets/` | The page around every answer | The application |
| `app/migrations/` | The tables, as plain SQL | RustHost |
| `app/schemas/settings.json` | The settings an operator can change | RustHost |
| `src/` | The handlers. Not part of the site | You |

The database, the attachments and the settings are in `notes-data/app-data/notes/`, so you can replace the application without losing them.

## Things worth copying

- **Every query names the account.** RustHost does not know who owns a note, a file or a job. `src/lib.rs` looks each one up together with the signed-in account, and answers "not found" for those of others.
- **Every form has a token** from `sessions.form-token`. Without it, a browser on plain HTTP cannot prove that a form came from this site.
- **A note and its file are stored together**, with `transaction.keep-file`. If anything fails, neither is.
- **A copy is started once and finished by a task**, `store-copy`, which runs when the job has ended in whatever way.
- **Sign-in attempts are limited** with `sessions.allow`.

## Change it

Edit the source, build it, copy the module again and run `app approve` once more. A new version that needs other tables adds `migrations/0002_….sql` and raises `schema` in `app.toml`. Never edit a migration that a published version has applied: RustHost refuses it and keeps the data as it is.
