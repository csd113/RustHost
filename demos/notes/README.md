# Portable Notes

Notes is a small example for the private engine alpha. Each account has its own notes, attachments and copy history. The application works offline without plugins. Use disposable accounts and files.

## 1. Make the archive on a developer machine

Run these shell commands from the repository root on macOS or Linux. Set `DEMO` to the absolute path of a fresh, private directory outside the checkout. If the pinned toolchain lacks the target, add it with `rustup target add wasm32-wasip2` on this machine.

```sh
mkdir -p "$DEMO"
cargo build --locked --release --target wasm32-wasip2 --manifest-path demos/notes/Cargo.toml --target-dir target/apps
cargo build --locked --release --workspace --all-features
cp -R demos/notes/app "$DEMO/notes"
mkdir -p "$DEMO/notes/handlers"
cp target/apps/wasm32-wasip2/release/notes.wasm "$DEMO/notes/handlers/app.wasm"

builder="$PWD/target/release/rusthost-engine"
"$builder" --data-dir "$DEMO/tools" package validate "$DEMO/notes"
"$builder" --data-dir "$DEMO/tools" package build "$DEMO/notes" --out "$DEMO/dist"
"$builder" --data-dir "$DEMO/tools" package build "$DEMO/notes" --out "$DEMO/repeat"
archive="$DEMO/dist/notes-0.1.0.rha"
cmp "$archive" "$DEMO/repeat/notes-0.1.0.rha"
"$builder" --data-dir "$DEMO/tools" package inspect "$archive"
unzip -Z1 "$archive"
shasum -a 256 "$archive"
```

The same input bytes give the same archive. A different toolchain can produce different component bytes. **Package digest** identifies the contents through `package.sums`. The last command hashes the whole file, including its ZIP representation. Neither establishes who made an unsigned file. Distribute only the finished archive to an operator who can verify its origin.

| In the archive | Purpose |
| --- | --- |
| [`app.toml`](app/app.toml) | The stable ID `notes`, routes, tasks, runtime and grants |
| [`public/`](app/public/) | The stylesheet and a small progress script, accessible to visitors |
| [`assets/page.html`](app/assets/page.html), `handlers/app.wasm` | Private template and the component built from [`src/`](src/) for [`app-with-tasks`](../../wit/app.wit) |
| [`migrations/`](app/migrations/), [`schemas/settings.json`](app/schemas/settings.json) | Application SQL and the operator settings schema |
| `package.sums` | Hashes of the files supplied by the developer |

Keep source, account data, credentials and the instance directory out of the input tree. The builder checks the supplied component with Wasmtime. It never invokes Cargo or runs the application to make the package.

### Distribute an application through GitHub Releases

For your own application, attach the finished `.rha` to a release in the application's repository. Include the archive SHA-256, required host API, requested permissions and any required or optional plugin versions in the release notes. One archive works across supported hosts. Native plugins are separate downloads for each platform.

Download the `.rha` from the release assets. Check its origin and SHA-256, then [inspect and validate it](../../docs/operations.md#packages) before approving installation or an update. GitHub's automatic source archives are not installable application packages.

## 2. Install on a clean host

Use an existing `rusthost-engine` binary for the host platform. Copy `notes-0.1.0.rha` into a new working directory alongside the binary. The operator needs no compiler, plugin or source checkout. For a local trial, start in that directory with two free loopback ports.

```sh
mkdir -m 700 notes-data
cat >notes-data/settings.toml <<'TOML'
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
./rusthost-engine --data-dir notes-data package validate ./notes-0.1.0.rha
./rusthost-engine --data-dir notes-data app install ./notes-0.1.0.rha --without thing
./rusthost-engine --data-dir notes-data --headless
```

Review the unsigned origin, digest, database migration, sessions, files and tasks before confirming. Decline the optional text plugin for now. Wasmtime compiles the portable component internally and caches compiled code under `runtime/app/cache/`.

Open [Notes](http://127.0.0.1:31153/) and create a synthetic account with a password of at least ten characters. Save a note with a small UTF-8 `.txt` attachment. Edit the text, download the original and compare it with the input. Create and delete a second note. **Copy in capitals** explains when the plugin is unavailable. Sign out and back in. A second account in a private window should see an empty list and get a 404 for the first account's note and attachment.

Use a second terminal in the same host directory for management. These commands reach the running instance.

```sh
./rusthost-engine --data-dir notes-data app status
./rusthost-engine --data-dir notes-data app settings --set open_registration=false
```

Sign out to see registration close. Existing accounts can still sign in. Stop the server with Ctrl+C and repeat the last server start command. The database, private files and settings live in `notes-data/app-data/notes/`, separate from the code in `site/`. Check the saved note and attachment after the restart. The [local administration page](http://127.0.0.1:31154/) has the same application settings and a separate operator login.

For unpacked development, place the contents of the assembled directory in an otherwise empty `site/` on a separate, stopped instance. Run `app approve` with its data directory before starting the listener. **An unactivated folder is public**, including `app.toml`, handlers, migrations and templates. The manifest alone never switches modes. [Operations](../../docs/operations.md#activation-and-operation) explains cancellation and reload.

## 3. Try a native plugin on a disposable host

This optional step uses the repository's [SDK test program](../../tests/fixtures/test_plugin.rs) and [fixture manifest](../../tests/fixtures/thing/plugin.toml). It exercises generic calls with benign text. It performs no media conversion. A native plugin runs with the host account's privileges. Use only a fixture you built and trust.

On the developer machine, build for the same operating system and architecture as the test host. The example uses the developer machine's native target.

```sh
cargo build --locked --release --example test-plugin
target=$(rustc -vV | sed -n 's/^host: //p')
target/release/rusthost-pack plugin --manifest tests/fixtures/thing/plugin.toml \
  --binary target/release/examples/test-plugin --target "$target" --out "$DEMO/dist"
```

Transfer the resulting `.rhp` to the disposable host as `text-test.rhp`. Review its two operations, explicitly trust this unsigned test build and enable it separately. Reapprove Notes so the application may call those operations.

```sh
./rusthost-engine --data-dir notes-data plugin install ./text-test.rhp --no-enable --trust-unverified
./rusthost-engine --data-dir notes-data plugin enable thing
./rusthost-engine --data-dir notes-data plugin settings thing --set limits.max_concurrent_jobs=2
./rusthost-engine --data-dir notes-data app approve
```

- Open the note and select **Check plugin (JSON)**. The immediate `thing.bops` answer includes `"bops":3`.
- Start **Copy in capitals**. The `thing.copy` job takes the original as `source` and returns `copy`. Watch measured progress, cancel a running attempt, then choose **Retry copy**. With scripts disabled, use **Refresh status**. Automatic updates stop after 60 sequential checks or a fetch failure.
- Download the result and the original. Use ASCII input for a byte comparison with `LC_ALL=C tr '[:lower:]' '[:upper:]'`. Run copies for two accounts, cancel one, then repeat with `limits.max_concurrent_jobs=1` to see queuing.
- Under **Plugins** in administration, switch off the fixture after reading the impact. Notes and earlier downloads still work. Re-enable it to restore the calls. To decline both calls explicitly, run `app approve --without thing`.

[`src/lib.rs`](src/lib.rs) checks sessions, limits sign-in attempts and stores each note with its file in one transaction. Every form includes a token. [`src/copies.rs`](src/copies.rs) checks the account through the note before showing a job, changing it or returning its file.

Notes reserves a row for each attempt before it starts or retries a job. If the copy finishes before Notes records the job ID, registration saves the result. Otherwise the `store-copy` task records the outcome even when the browser leaves. The page and scheduled task can reconcile unfinished rows. The application keeps its history independently of RustHost's limited list of finished jobs.

Deletion queues the original and results for cleanup, including late outputs. Cleanup waits while a job ID is still being registered. The hourly task clears abandoned reservations older than ten minutes in batches of 32.

## 4. Replace the package without replacing its data

On the developer machine, use a disposable copy to simulate a compatible patch. Only this test input changes version.

```sh
cp -R "$DEMO/notes" "$DEMO/patch"
sed 's/^version = "0.1.0"$/version = "0.1.1"/' "$DEMO/notes/app.toml" >"$DEMO/patch/app.toml"
printf 'First patch\n' >"$DEMO/patch/public/edition.txt"
"$builder" --data-dir "$DEMO/tools" package build "$DEMO/patch" --out "$DEMO/dist"
```

Transfer the new archive to the host directory. Review the update and check [the added public file](http://127.0.0.1:31153/edition.txt), the same account, original, history, results and registration setting.

```sh
./rusthost-engine --data-dir notes-data app update ./notes-0.1.1.rha
./rusthost-engine --data-dir notes-data app status
```

An optional grant declined for an earlier version stays off on update unless explicitly requested with `--with thing`. Update refuses older versions. A separate `app downgrade ./notes-0.1.0.rha` asks for confirmation and requires the same database schema. A new application schema needs a new numbered migration. Never edit SQL that an installed copy has already applied.

If activation fails before commit, RustHost restores the old deployment and database. After interruption, restart with the same data directory and keep all recovery files together. A committed change stays committed even if cleanup needs attention. Check `app status` and [recovery guidance](../../docs/operations.md#activation-and-operation) before retrying.

`app remove notes` restores the starter site and retains private data. Check `app kept-data` and reinstall the matching package to use it again. Only after removal, `app delete-data notes` permanently erases those records and files. Both actions require a fresh administrator password in a terminal or the administration page. Deletion also requires typing `notes`. Use the same `--data-dir notes-data` throughout.
