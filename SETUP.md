# Setup guide

[Home](README.md) · [Operations reference](docs/operations.md) · [Development](CONTRIBUTING.md)

For Engine 2.0.0-alpha.1, [build from source](CONTRIBUTING.md#build-from-source). The downloads of v1.2.1 are the legacy version, with [a guide of its own](https://github.com/csd113/RustHost/blob/v1.2.1/SETUP.md). The commands below assume you are in the folder containing the binary. On Windows, replace `./rusthost-engine` with `.\rusthost-engine.exe`.

## Keep your site and settings together

```sh
./rusthost-engine --data-dir ./rusthost-data
```

The first run creates `settings.toml` and a starter page. You own those two; RustHost manages everything in `app-data/`, `plugins/` and `runtime/`, which are never served. Its subdirectories appear when a service first needs them:

```text
rusthost-data/
  settings.toml          your configuration
  site/                  your public files
    index.html
  app-data/<app-id>/     an application's database, files, settings and secrets
  plugins/<id>/          an optional plugin: package, settings, secrets, private state
  runtime/
    instance.lock        lets only one RustHost use this folder
    admin/               the sign-in of the administration page, received files
    app/                 which application is active, and compiled code
    control/             how commands reach a running RustHost
    plugins/             sources and their keys, downloaded catalogues, unfinished installations
    jobs/                files of running plugin jobs, emptied at startup
    logs/                rusthost.log, access.log and rotated copies
    tls/
      dev/               self-signed certificate and key
      manual/            suggested place for your own certificate and key
```

Put your files in `site/`. Edit `settings.toml` to change how RustHost runs, then restart. Pressing `R` only rescans the site; it does not reload settings. Without `--data-dir`, the data folder defaults to `rusthost-data` next to the executable.

## Change the common settings

Edit the existing sections in the generated file. The snippets in this guide are **edits to that file**, not complete replacement configurations. Do not create a second copy of a section.

| Setting | Default | Use |
| --- | --- | --- |
| `[server] bind` | `"127.0.0.1"` | Local HTTP only; use a LAN address or `"0.0.0.0"` to accept connections from other machines |
| `[server] port` | `8080` | HTTP port |
| `[site] directory` | `"site"` | Site folder, relative to the data directory |
| `[site] index_file` | `"index.html"` | Default page |
| `[tls] enabled` | `false` | Start HTTPS |
| `[logging] enabled` | `true` | Write runtime logs |
| `[console] interactive` | `true` | Show the dashboard |
| `[admin] port` | `9080` | Port of the [administration page](#manage-rusthost-in-the-browser) |

For a single-page app, add `spa_routing = true` under `[site]`. Unknown routes then serve the index page. Optional `error_404` and `error_503` values name custom HTML files relative to the site folder.

To automatically refresh the site snapshot when files change, set `rescan_interval_secs = 30` under `[site]` in `settings.toml` and restart RustHost. The interval is in seconds; omit it or set it to `0` to keep scheduled rescans off. Manual refresh remains available. RustHost waits for each rescan to finish before scheduling the next and keeps serving requests during the scan.

Directory listings and dotfile access are off in managed mode. Their settings are `enable_directory_listing` and `expose_dotfiles` under `[site]`. Keep private files outside the site folder.

To use a PNG as the site icon, edit `[site]`:

```toml
[site]
favicon = "assets/site-icon.png"
```

The path must stay inside the site folder. The file type selects the address. For example, the PNG above answers `/favicon.png`. Other icon types such as `/favicon.svg` are served as ordinary site files.

RustHost sends a fixed `Permissions-Policy` that blocks the camera, microphone and geolocation. Changing the content security policy does not enable those browser APIs.

## Manage RustHost in the browser

While RustHost runs with a data folder, open `http://127.0.0.1:9080` on the same computer and sign in. The first time, the username and the password are both `admin`. Choose others under **Account** at the end of the page.

![The administration page with addresses, state, and charts of CPU and memory](docs/images/admin-overview.jpg)

One page has everything: how the site is doing, the application, plugins, Tor hosting and the settings in effect. Your website does not change, and visitors cannot open this page.

- **The server is somewhere else?** Leave the settings alone and connect through SSH: `ssh -L 9080:127.0.0.1:9080 you@server`. Then open the address above on your own computer.
- **Forgot the password?** Run `./rusthost-engine admin set-login <username>` on the server and type a new password. If the page has its usual address `127.0.0.1`, `./rusthost-engine admin reset-login` works too: it returns to `admin` / `admin`, which nobody can use at another address.
- **The page does not open?** `./rusthost-engine admin status` says why. If another program uses the port, set another `port` under `[admin]` and restart.

These commands need `--data-dir` if you started RustHost with it. More in the [operations reference](docs/operations.md#administration-page).

## Run without the dashboard

```sh
./rusthost-engine --data-dir ./rusthost-data --headless
```

Use this with a service manager or remote shell. This way never asks anything and installs no plugin. Stop with Ctrl+C or your service manager's normal stop signal. Use a writable data directory and keep one instance per directory.

## Enable HTTPS

### Local HTTPS

Edit `[tls]`:

```toml
[tls]
enabled = true
port = 8443
```

Open `https://localhost:8443`. RustHost creates a self-signed certificate; browsers will warn because they do not trust it. Plain HTTP remains available unless you enable redirects.

### Your own certificate

Place the PEM certificate chain and private key inside the data directory, enable TLS, and add:

```toml
[tls.manual_cert]
cert_path = "runtime/tls/manual/fullchain.pem"
key_path = "runtime/tls/manual/privkey.pem"
```

Both paths must stay within the data directory, and each file must be at most 1 MiB. Restart after replacing them.

To use the standard ports, set `port = 443` under `[tls]`. To send plain HTTP visitors to HTTPS, also set `redirect_http = true` and `http_port = 80`. The redirect then replaces the normal HTTP listener. It accepts only host names covered by the certificate, plus the bind address and loopback names. Ports below 1024 may need OS privileges or port forwarding.

RustHost sends HTTP Strict Transport Security (HSTS) with a one-year lifetime and `includeSubDomains` on HTTPS responses. Before using a trusted certificate on a parent domain, make sure its subdomains can also serve HTTPS.

RustHost does not request or renew certificates. Get one with a separate certificate client, or put a TLS-terminating proxy in front, and restart RustHost after each renewal.

**Behind a reverse proxy**, visitors reaching RustHost through the same proxy address share the default limit of 16 simultaneous connections. RustHost drops excess connections. Size the proxy’s upstream connection pool and `[server] max_connections_per_ip` together, and enforce individual visitor limits at the proxy.

## Publish the site over Tor

This is optional and needs the Arti plugin, a separate program. The first start of the dashboard offers it: **Install Arti plugin to enable Tor hosting (recommended)**. Press `Y` to look for it or `N` to skip. Skipping contacts nobody, and the offer stays in the menu under Tor. The [administration page](#manage-rusthost-in-the-browser) has the same offer.

The recommendation and `tor install` check only the official source. RustHost checks the immutable GitHub release and the package SHA-256. If no compatible official release is available, setup stops even if a custom source offers the same ID. To choose a different publisher yourself, compare its public key, add its source and request its package explicitly.

```sh
./rusthost-engine source add <owner/repo> --name custom --key <public key>
./rusthost-engine plugin check-updates --source custom
./rusthost-engine plugin install rusthost-arti --source custom
```

For an offline installation, supply the local package and any required dependencies together.

```sh
./rusthost-engine plugin install ./rusthost-arti-<version>-<target>.rhp
```

Both paths show the publisher and permissions and ask before installation. After enabling the plugin, use the status command to follow its first connection.

```sh
./rusthost-engine tor status
```

Your site needs no other change: the plugin publishes the files that RustHost serves over HTTP. If the site must stay anonymous, keep `bind` at `127.0.0.1` and check that your pages do not name you. More in the [operations reference](docs/operations.md#tor-hosting).

## Run an application

A site can also be a program that answers requests, with a database, sign-in and uploads. It comes as one file that ends in `.rha`, compiled by its author. The [Playground](https://github.com/csd113/RustHost-Apps/blob/main/playground/README.md) starts without plugins. Install optional plugins separately to try operations with local samples.

Your site folder must still be empty, apart from the starter page. Drop the file on the [administration page](#manage-rusthost-in-the-browser), or run:

```sh
./rusthost-engine app install ./notes-0.1.0.rha
```

RustHost shows whether it could verify the publisher, what the application may do and which plugins it uses. It asks for your approval. Until you agree, your site stays as it is. Later versions go in with `app update`. `app remove` takes the application away and keeps its data. More in the [operations reference](docs/operations.md#packages).

### From a folder

You can also put the application's files into `site/` yourself, without the starter page `index.html`. Nothing there runs until you say so:

```sh
./rusthost-engine app approve
```

**Until then the folder is an ordinary static site, and every file in it is public.** Approve it before you start RustHost, or before you put anything secret there. More in the [operations reference](docs/operations.md#applications).

## Troubleshoot

```sh
./rusthost-engine doctor --data-dir ./rusthost-data
```

Doctor checks the configuration, paths, listeners, TLS, favicon, and logging without starting the server. Results use `PASS`, `WARN`, `FAIL`, and `NOT RUN`. The dashboard's Doctor page runs the same checks against the running server. Check `runtime/logs/rusthost.log` for runtime errors.

| Problem | Next step |
| --- | --- |
| Port is in use | Stop the other process or change the configured port; restart RustHost |
| Changed settings have no effect | Restart; `R` only rescans site files |
| Site rescan fails | Check permissions, file paths, configured error pages, and the scan limits in the operations reference |
| HTTPS browser warning | Self-signed certificates are untrusted; configure your own trusted certificate |
| The whole site answers `503` | An application is waiting for approval or cannot run. `app status` names the reason |
| Favicon missing | Check the path under the site folder and request the address that matches its file type |

## Upgrade

**From v1.2.1 or another legacy version:** start with a new data directory. The engine does not read, convert or import legacy settings, certificates, Tor identities or other data. Copy your site files into the new `site/` and enter your settings again. Removed settings are errors, not ignored: startup stops, names them, and leaves the file unchanged. The [changelog](CHANGELOG.md#engine-alpha-change-details) lists them. Keep the old directory until you no longer need it.

**Between builds of the engine alpha:** stop RustHost, back up the data directory, replace the executable and start it with the same `--data-dir`. Formats may still change without a conversion before the first engine release. A file that no longer fits is reported and left as it is.

If the settings file is missing, RustHost generates defaults without replacing an existing site or runtime data. Losing settings restores default behavior, so restore your saved configuration before restarting.
