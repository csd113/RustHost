# Postboard

A public timeline in one portable RustHost application, `rustpost-demo`. Anyone can read the latest posts or load older ones. An account lets you publish, edit your text and delete your own posts. The package starts empty. It requires the host's sessions, files, SQLite database and tasks. **Text posting works without native plugins.**

## Install the package

You need a compatible `rusthost-engine` with application API 1.0 and the compiled `rustpost-demo-0.1.0.rha`. No Cargo, separate web server or external database is needed.

1. Set `engine` to the absolute path of the binary and `DEMO` to a private folder containing the archive. Follow [Prepare a clean host](../README.md#prepare-a-clean-host) to create an empty `data/site` and loopback settings. Stay in `$DEMO`.
2. For attachments, [install and enable](../README.md#install-a-native-plugin) either or both trusted, target-compatible native packages. Check their source and hashes first. The application archive contains neither plugin.
3. Inspect the unsigned application and compare its archive SHA-256 with the expected value. Review the install plan, including schema 1, the four capabilities, the two tasks and any optional operations. Confirm only the permissions you intend to grant.

```sh
archive="$DEMO/rustpost-demo-0.1.0.rha"
shasum -a 256 "$archive"
"$engine" --data-dir data package inspect "$archive"
"$engine" --data-dir data package validate "$archive"
"$engine" --data-dir data app install "$archive"
"$engine" --data-dir data app status
```

To decline an operation, add `--without rusthost-image` or `--without rusthost-transcode` to the install command. After adding or enabling a missing converter, run `"$engine" --data-dir data app approve` and review the grants again. An installed plugin alone cannot override a declined permission.

Once the site is **active**, run `"$engine" --data-dir data --headless`. Open [the public feed](http://127.0.0.1:31155/) with JavaScript enabled, adjusting the port if needed. Stop with Ctrl+C. To close registration without affecting sign-in, run `"$engine" --data-dir data app settings --set open_registration=false`.

## Try it

Choose **Join**, enter a name (1–24 ASCII letters, digits or underscores) and a password of at least ten characters. Choose **Sign in** for an existing account. Use synthetic data for local trials. Write 1–1,000 characters, optionally **Attach** one file and describe it, then **Publish**. Everyone can read the result. The pencil edits the text without reconverting media. The bin asks before deleting.

| Optional operation (plugin version `^0.1`) | Source | Public result |
| --- | --- | --- |
| `rusthost-image.convert` | JPEG, PNG or GIF up to 64 MiB | Lossless WebP without EXIF, including animation for multi-frame GIFs |
| `rusthost-transcode.video` | Supported finalized MP4 or WebM up to 128 MiB | VP9 WebM with Opus when audio is present |

Try a progressive H.264 MP4 with AAC-LC or no audio, or a VP9 WebM. See [sample files](../README.md#make-sample-files). The plugin defaults also limit image canvases to 24 million pixels and GIFs to 240 frames and 120 seconds. Video defaults include 600 seconds, 2,048 pixels per side and 2,073,600 pixels per frame. Codec, work, memory and operator limits may reject smaller files.

- A post with media stays private until the converter succeeds and the app verifies the file. The owner sees a stage and a percentage only when measured. A fast job can finish between polls. Reload to recover pending work. **Check status** resumes paused checks. **Cancel** requests a stop, which can lose a race with completion.
- Up to four attachments can be pending per account. A failed or cancelled job leaves a private notice with reusable text. Dismiss it or let maintenance expire it after a day. Submission failures such as missing permissions leave the draft in the page. Remove the attachment to publish just the text.
- The guest cannot enumerate live plugins. Check the operator's plugin settings, enablement and application grants if a converter is unavailable. Published media remains readable while converters are disabled. A server restart can interrupt a running conversion.
- Reload a stale tab after changing accounts. This small example has no password recovery, moderation tools or live push updates.

## Build from source

From the RustHost checkout with the [pinned toolchain](../../../rust-toolchain.toml), choose a new absolute `DEMO` directory outside the checkout. These commands create only the staging folder and package tools data there. Add the target with `rustup target add wasm32-wasip2` if needed.

```sh
set -e
umask 077
mkdir "${DEMO:?Set DEMO to a new absolute directory}"
cargo build --locked --release --workspace --all-features
cargo build --locked --release --target wasm32-wasip2 \
  --manifest-path tests/fixtures/rustpost-demo/Cargo.toml --target-dir target/apps
engine="$PWD/target/release/rusthost-engine"
cp -R tests/fixtures/rustpost-demo/app "$DEMO/app"
mkdir "$DEMO/app/handlers"
cp target/apps/wasm32-wasip2/release/rustpost_demo.wasm "$DEMO/app/handlers/app.wasm"
"$engine" --data-dir "$DEMO/tools" package validate "$DEMO/app"
"$engine" --data-dir "$DEMO/tools" package build "$DEMO/app" --out "$DEMO"
"$engine" --data-dir "$DEMO/tools" package validate "$DEMO/rustpost-demo-0.1.0.rha"
```

Use [the installation steps](#install-the-package) with the resulting archive. See [Contributing](../../../CONTRIBUTING.md#validate-changes) for the standalone guest checks and the portable integration suite.

## How publication works

The guest generates bindings from [the shared WIT](../../../wit/app.wit). The [initial schema](app/migrations/0001_init.sql) links each post to the numeric account ID in the host session. The public feed selects published rows in pages of 12 by publication time and ID. Private status, cancellation, editing and deletion check the owner in SQL.

[Submission](src/application/conversions.rs) reserves a row, commits, then starts a job with the temporary upload. The [completion task, polls and scheduled maintenance](src/application/results.rs) reconcile into the same row. The transaction retains a verified result and makes the post visible together. Only the published media route returns a host file, with byte ranges for seeking. The database queues originals and deleted outputs for retirement, retried every ten minutes.

Keep `data/app-data/rustpost-demo/` private. Accounts, posts and completed files live there independently of browser state, package contents and limited host job history. For an ordinary update, review `"$engine" --data-dir data app update "$newer_archive"` with a newer compatible package of the same ID. The host preserves data and declined choices. Never replace installed files or edit an applied migration.
