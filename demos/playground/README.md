# Plugin Playground

Run this debugger on a **private, disposable loopback host**. Anyone who can reach the site can submit work within the approved grants, including changes to the shared synthetic search index. Keep it off public sites and Tor. The package contains small synthetic samples and no native programs.

## Build and install

From the engine checkout on macOS or Linux, use the pinned toolchain with the `wasm32-wasip2` target installed. Set `TRIAL` to a new absolute directory outside the checkout. Choose two free loopback ports. The example stops if the directory exists.

```sh
set -e
umask 077
mkdir "${TRIAL:?Set TRIAL to a new private directory}"
cargo build --locked --workspace --all-features
cargo build --locked --release --target wasm32-wasip2 \
  --manifest-path demos/playground/Cargo.toml --target-dir target/apps
engine="$PWD/target/debug/rusthost-engine"
cp -R demos/playground/app "$TRIAL/app"
mkdir "$TRIAL/app/handlers"
cp target/apps/wasm32-wasip2/release/playground.wasm "$TRIAL/app/handlers/app.wasm"
cd "$TRIAL"
"$engine" --data-dir tools package validate app
"$engine" --data-dir tools package build app --out dist
archive=dist/playground-0.1.0.rha
"$engine" --data-dir tools package inspect "$archive"
"$engine" --data-dir tools package validate "$archive"
mkdir data data/site
cat >data/settings.toml <<'TOML'
[server]
bind = "127.0.0.1"
port = 31761
auto_port_fallback = false
open_browser_on_start = false
[admin]
bind = "127.0.0.1"
port = 31762
[site]
[logging]
[console]
[identity]
TOML
"$engine" --data-dir data app install "$archive"
"$engine" --data-dir data app status
"$engine" --data-dir data --headless
```

Review the package identity, database, files, sessions, tasks and optional operations before approving. Open [Playground](http://127.0.0.1:31761/) with JavaScript enabled. Stop with Ctrl+C. Use the same binary and data directory for management.

## Run an operation

Select a plugin and operation, choose a preset and expand **Request JSON**. Use **Run once** for a single request. File inputs accept one local file up to 16 MiB. The provider validates its contents. Host and plugin limits can be lower. Jobs show the reported state and progress when available. Quick jobs can finish before the first poll.

| Plugin | Operations and results |
| --- | --- |
| Image | Inspect a PNG, convert to WebP, JPEG or PNG, fit a thumbnail, or convert a six-frame GIF to animated WebP. Animation uses `rusthost-image.convert`. **Copy EXIF** makes a separate confirmed call with a local still and requires provider permission. EXIF can expose location, device details and thumbnails. |
| Transcode | Probe an MP4, encode a video or audio file, or plot the measured peak levels of a short test tone. The response includes the provider's metadata. Playback depends on browser codec support. |
| [Documents development contract](https://github.com/csd113/RustHost-Plugins/tree/rusthost-documents-0.1/rusthost-documents) | Render Markdown as escaped HTML source, preview the first PDF page, extract text or create a PDF. Download the generated PDF to inspect it. |
| [Search development contract](https://github.com/csd113/RustHost-Plugins/tree/rusthost-search-0.1/rusthost-search) | Run Update to seed two synthetic records, then Search for tea or mint. Drop index requires confirmation and affects only the shared `playground` index. No user documents or visitor-supplied access labels. |

**Availability.** The displayed range is the manifest request. The sidebar shows the last observed call, never an installed version. With no plugins, the first call can return `not-approved` because RustHost checks the grant first. After approval a removed provider can return `not-installed` and a disabled one returns `disabled`. The page distinguishes incompatible providers, unknown operations, rejected inputs, queue limits and failures. Messages describe the returned code without forwarding private diagnostics.

Use [administration](http://127.0.0.1:31762/) or `plugin show <id>` for actual versions and state. Install only trusted [host-compatible packages](../../docs/operations.md#plugins), enable them separately and review the app grants with `app approve` or **Review permissions**. Review the entire Image grant including EXIF. Keep EXIF disabled unless needed. Development contracts are optional and do not imply a release is available. [Arti](../../docs/operations.md#tor-hosting) and [Backup](../../docs/operations.md#persistence-and-backup) are operator tools with no guest calls.

The submitting browser session owns status, cancellation and downloads. Successful single-job files are eligible for cleanup after 15 minutes. Download them promptly, since host job history is also bounded. Completion tasks retire inputs and stress outputs even when the page closes. A scheduled task retries cleanup. Keep the data directory private.

## Optional stress test

Expand **Stress test** on the desired plugin and explicitly choose **Start stress test**. Each panel keeps its own selected operation, inputs, counters and recent failures while switching plugins. Defaults are three attempts, one at a time. The controls allow 1–12 attempts and 1–3 in flight per panel, using the same sample or local file up to 1 MiB. Copy EXIF and Drop index are excluded. The guest also rate-limits submissions to 24 per operation per visitor per minute. Existing host limits apply throughout.

Completed counts terminal successes, failures and confirmed cancellations. Admission refusals without a job ID, unknown outcomes and unsent attempts stay separate. Mean end-to-end latency covers submission through the observed final response for completed calls, including queuing and polling. Requested concurrency limits client submissions and says nothing about actual parallel execution. Throughput counts successes per elapsed second. Failure groups use the returned code. The five most recent failures per plugin last until a reload. **Cancel stress test** stops new submissions and requests cancellation of active jobs. An immediate request must return on its own. A job may finish before cancellation reaches it. If tracking is lost, check the host before retrying. Closing the page stops dispatch but does not cancel submitted work.

## Add an operation

1. Check that the provider manifest allows app callers. Confirm the version, job or immediate kind, input and output slots, parameter schema and safe result fields. Add the optional grant to [app.toml](app/app.toml).
2. Add an entry to [operations.json](src/operations.json) under its plugin. Give it a unique name, the exact operation ID and a small map of labelled JSON presets. The guest resolves only those presets. Use `immediate` for a request and `confirm` for actions excluded from stress tests.
3. For files, include a synthetic sample and an input type from [playground.js](app/public/playground.js). Review the output slot and media allowlist in [playground.rs](src/playground.rs). Extend validation and rendering if the contract differs. Keep raw HTML inert.
4. Rebuild, inspect and try the package without providers, then with a compatible approved provider. Check real output and failure states. Stress tests are always manual.
