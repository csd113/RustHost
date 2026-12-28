# RustHost demos

Try [Notes](notes/README.md) first if you have no native plugins. For an ordinary static page, [start with HTML](../README.md#try-it). Neither needs a media plugin.

| Demo | What to run | Plugins |
| --- | --- | --- |
| [Notes](notes/README.md) | Private notes, text attachments and a portable package | None needed. The optional SDK fixture copies text. |
| [Image to WebP](image/README.md) | Unpacked, `MODE=image` | Image |
| [Video to WebM](transcode/README.md) | Unpacked, `MODE=transcode` | Transcode |
| [Both together](combined/README.md) | Unpacked, `MODE=combined` | Image and Transcode for both controls |
| [Media Workshop](media-workshop/README.md) | Install a compiled `.rha` with a private gallery | Image required, Transcode optional |
| [Postboard](rustpost-demo/README.md) | Install a public feed with accounts, editable posts and converted attachments | Text works alone. Image and Transcode are independently optional. |

The three unpacked demos share [one WebAssembly component](media-workshop/src/) and [one browser interface](media-workshop/app/public/). The manifest chooses the routes and permissions. The combined folder is also the input to the standard package builder.

## Build a media folder

For developers on macOS or Linux. Run from the RustHost checkout. Set `DEMO` to a **new absolute directory** outside it and choose one mode. Use a fresh directory for each trial. Add the target with `rustup target add wasm32-wasip2` if needed.

```sh
DEMO="$HOME/rusthost-media-trial"
MODE=combined
umask 077
mkdir "$DEMO" &&
cargo build --locked --release --workspace --all-features &&
cargo build --locked --release --target wasm32-wasip2 \
  --manifest-path demos/media-workshop/Cargo.toml --target-dir target/apps
```

Continue only after the build succeeds. The builder expects the compiled handler in its final location.

```sh
engine="$PWD/target/release/rusthost-engine"
cp -R demos/media-workshop/app "$DEMO/app"
mkdir "$DEMO/app/handlers"
cp target/apps/wasm32-wasip2/release/media_workshop.wasm "$DEMO/app/handlers/app.wasm"
case "$MODE" in
  image|transcode) cp "demos/$MODE/app.toml" "$DEMO/app/app.toml" ;;
  combined) ;;
  *) echo "Choose image, transcode or combined" >&2; false ;;
esac &&
"$engine" --data-dir "$DEMO/tools" package validate "$DEMO/app"
```

Check the displayed ID and operations against the selected walkthrough. For a portable install, go to [Build the package](media-workshop/README.md#build-the-package). For development, continue below with the assembled folder.

## Prepare a clean host

Use a new private directory on the host. For a local developer trial, `DEMO` and `engine` are already set above. For an operator trial, set them to the directory holding your compiled package and the absolute path of your host's `rusthost-engine`. Use two free loopback ports. Stop if `data` exists.

```sh
cd "$DEMO" &&
umask 077 &&
mkdir data data/site &&
cat >data/settings.toml <<'TOML'
[server]
bind = "127.0.0.1"
port = 31155
auto_port_fallback = false
open_browser_on_start = false
[admin]
bind = "127.0.0.1"
port = 31156
[site]
[logging]
[console]
[identity]
TOML
```

Stay in this directory for management and startup. Use the same `--data-dir data` each time.

## Install a native plugin

For an official package, set `ID=rusthost-image` or `ID=rusthost-transcode` in your terminal. Check the available versions and review each installation separately.

```sh
"$engine" --data-dir data plugin check-updates --source official
"$engine" --data-dir data plugin available
"$engine" --data-dir data plugin install "$ID" --source official
"$engine" --data-dir data plugin settings "$ID"
```

### Offline development packages

Obtain a compatible `.rhp` for the **host's operating system and CPU** from a developer you trust. It runs with the host account's privileges, including during installation. The development packages used here were unsigned. Verify the publisher and expected archive SHA-256 through an independent channel. The internal package digest identifies the contents. Neither checksum authenticates a publisher.

For each plugin the selected demo needs, set `RHP` to the verified absolute file path and `ID` to `rusthost-image` or `rusthost-transcode`. Review its target, version, permissions and origin. These commands are for an unsigned package on a **disposable local instance**.

```sh
shasum -a 256 "$RHP"
"$engine" --data-dir data package inspect "$RHP"
```

Only if the checks match and you choose to trust the program, install it offline, then enable it explicitly.

```sh
"$engine" --data-dir data plugin install "$RHP" --no-enable --trust-unverified
"$engine" --data-dir data plugin enable "$ID"
"$engine" --data-dir data plugin settings "$ID"
```

Alternatively, [Media Workshop](media-workshop/README.md#install-in-the-browser) shows the browser steps with an empty site. Never put native packages in the public folder.

## Approve an unpacked site

**Keep the host stopped.** An `app.toml` alone leaves the folder public. Copy only the assembled files into the new empty site. Review the listed operations and grant the ones you intend to use.

```sh
cp -R "$DEMO/app/." data/site/
"$engine" --data-dir data app approve
"$engine" --data-dir data app status
```

Start only after the expected application is **active**. If a dependency is missing, install and enable it first, then review again.

```sh
"$engine" --data-dir data --headless
```

Open [the site](http://127.0.0.1:31155/) with JavaScript enabled. Choose **Create an account** with a synthetic name and a password of at least ten characters. Use [administration](http://127.0.0.1:31156/) separately. The initial local login uses `admin` for both fields. Change it before further use. Stop the server with Ctrl+C.

## Make sample files

Use an image you drew or a short synthetic clip. If you already have FFmpeg with libx264, these optional commands make a test pattern and a four-second silent video in the private trial directory. Run them on a developer machine. The host and demos never invoke FFmpeg.

```sh
ffmpeg -hide_banner -loglevel error -n -f lavfi -i testsrc2=size=1920x1080:rate=1 -frames:v 1 "$DEMO/pattern.png"
ffmpeg -hide_banner -loglevel error -n -f lavfi -i testsrc2=size=640x360:rate=24 -t 4 -an -c:v libx264 -pix_fmt yuv420p "$DEMO/pattern.mp4"
```

## Progress and privacy

Dropping one file starts work immediately. With the keyboard, use Tab to reach **Choose image** or **Choose video**, Space to open the picker and the **Convert** button to submit. Each submission gets a card. The bar shows a percentage only when the current stage reports one. A fast job can finish between checks. **Cancel** requests a stop. Wait for the final state before assuming cancellation won. **Refresh status** resumes paused checks without submitting again.

An unavailable converter needs a compatible, enabled plugin and an approved operation. Check **Plugins → Settings and limits** for size and execution limits. Use a smaller supported file after a refusal. A failed or cancelled conversion has no download.

If you switch accounts in another tab, reload the old page and check the account name before submitting a file. The demo rejects requests from the old page when the session has changed.

After activation, only `public/` and declared routes are served. The application checks ownership for each status, cancellation, preview and download. It keeps the submitted name, input size, outcome and successful result in private app data. It releases the uploaded source after processing. Keep the entire data directory private, including handlers, settings, database, stored files and runtime folders.
