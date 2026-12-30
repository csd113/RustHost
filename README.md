# RustHost

RustHost turns a folder of files on your computer into a website you can open in a browser. Give it your HTML, CSS, images, and JavaScript, and it serves those files at a web address while RustHost is running.

For example, you can preview a portfolio before putting it online and check that its pages, links, and images load.

> **RustHost Engine 2.0.0-alpha.1** uses a fresh data folder. Keep your existing v1.2.1 installation separate. The engine cannot import its settings or identities.

## Is RustHost right for my site?

RustHost serves **static sites**. These are sites made of files that are ready for the browser, such as hand-written pages, the finished output of a site generator, or a folder of PDFs and images. JavaScript can still run in the browser. For a database, logins or uploads, RustHost can also run applications written for its WebAssembly interface. See [what else it can do](#what-else-can-i-do).

- **Preview on your own computer.** The quick start below uses `127.0.0.1`, an address that points back to the computer where you open it.
- **Share with other people.** For devices on your network, configure RustHost to listen on that network and allow connections through your firewall. A public website needs a way for internet traffic to reach the machine running RustHost. If you want a domain name, set up DNS records to point that name to the machine. Keep private files outside the folder you serve. [Setup guide](https://github.com/csd113/RustHost/blob/main/SETUP.md)

## Privacy

RustHost does not log visitor IP addresses, forwarded addresses, request URLs, referrers or user agents. Its HTTP/HTTPS access log records only the time, response status, and known response size. Connection limits hold an address in memory; it is not written to disk.

RustHost does not phone home: no telemetry, analytics, crash uploads, automatic update checks, or visitor data sent to the project. RustHost's privacy policy does not control reverse-proxy logs or anything your site's own HTML or JavaScript loads in a visitor's browser.

These guarantees apply to new records. Older installs may still have identifying information in existing or rotated logs. Review those files separately before sharing them.

## Try it

### 1. Get RustHost

Look for the `v2.0.0-alpha.1` prerelease under [Releases](https://github.com/csd113/RustHost/releases). Choose the ZIP for your operating system and processor. Compare its SHA-256 with `SHA256SUMS.txt` from the same release, then extract the ZIP into a new folder. The builds are unsigned and macOS builds are not notarized. You can also [build from source](https://github.com/csd113/RustHost/blob/main/CONTRIBUTING.md#build-from-source).

Open a terminal (PowerShell on Windows) in the folder containing `rusthost-engine` or `rusthost-engine.exe`.

If you prefer the legacy v1.2.1, download a ZIP from its [release page](https://github.com/csd113/RustHost/releases/tag/v1.2.1) and follow [its guide](https://github.com/csd113/RustHost/blob/v1.2.1/README.md) instead of the steps below. Unlike the engine, it also publishes your site over Tor unless you add `--no-tor`.

### 2. Make a page and start RustHost

Create a folder called `first-site` next to the program. In that folder, save the following as a plain-text file named `index.html`. Browsers get this page when they visit the site's main address.

```html
<!doctype html>
<html lang="en">
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>My first site</title>
<style>
  body { margin: 4rem auto; padding: 0 1.5rem; max-width: 34rem;
         background: #f4efe8; color: #1f2430; font: 1.125rem system-ui; }
  h1 { border-top: 4px solid #c18d2a; padding-top: 1rem; }
</style>
<h1>Hello from my first site!</h1>
<p>RustHost is serving this page from my <code>first-site</code> folder.</p>
```

Run the command for your system.

**macOS or Linux**

```sh
./rusthost-engine --serve ./first-site
```

**Windows (PowerShell)**

```powershell
.\rusthost-engine.exe --serve .\first-site
```

### 3. Open your site

Leave RustHost running and open **[http://127.0.0.1:8080](http://127.0.0.1:8080)** in your browser. The terminal dashboard shows the address under **Endpoints**, and the browser should show **Hello from my first site!**

![The sample site open in Chrome with the heading Hello from my first site!](docs/images/first-site-in-browser.png)

You can point `--serve` at an existing website folder instead of `first-site`. Press `R` in the dashboard to rescan the folder after changing site files, then refresh your browser. Press `Q` followed by `Y` to stop RustHost.

## What else can I do?

- **Keep a site and its settings together.** RustHost can create `rusthost-data/settings.toml` and a starter page at `rusthost-data/site/index.html`. Use this mode to keep the same settings across restarts. [Setup guide](https://github.com/csd113/RustHost/blob/main/SETUP.md#keep-your-site-and-settings-together)
- **Keep old links working.** Set a redirect to send visitors from an old address to its replacement, or set a custom page for missing files. RustHost can also serve the main page for sites whose JavaScript handles navigation. [Configuration reference](https://github.com/csd113/RustHost/blob/main/docs/operations.md#configuration-reference)
- **Use HTTPS.** Set up HTTPS for encrypted browser connections, with your own certificate or a generated one for local development. [HTTPS setup](https://github.com/csd113/RustHost/blob/main/SETUP.md#enable-https)
- **Publish over Tor.** An optional plugin can give the same site a `.onion` address. [Tor hosting](https://github.com/csd113/RustHost/blob/main/docs/operations.md#tor-hosting)
- **Run an application.** A site can have code on the server, a database, sign-in and uploads, in a sandbox and without a separate service. An application comes as one file, and nothing in it runs before you have seen what it may do. You can update it, and remove it without losing its data. This is for developers, and the format may still change. [Applications](https://github.com/csd113/RustHost/blob/main/docs/operations.md#applications) · [Notes and media demos](https://github.com/csd113/RustHost/tree/main/demos) · [RHA agent development guide](docs/rha-agent-guide.md)
- **Manage it in the browser.** With a settings file, RustHost has an administration page of its own, separate from your website and open only to your computer. It shows how things are going and manages plugins, an application and Tor hosting. [Administration page](https://github.com/csd113/RustHost/blob/main/SETUP.md#manage-rusthost-in-the-browser)
- **Check on a site you leave running.** The terminal dashboard shows addresses, activity, and logs. With a settings file, you can run on a server without the dashboard and check whether RustHost is ready to serve requests. [Monitoring](https://github.com/csd113/RustHost/blob/main/docs/operations.md#monitoring-and-reloads)

## Future plugin compatibility

Native plugins currently ship separate executables for each supported OS and CPU architecture. A future goal is to also support portable WebAssembly component plugins: one `.rhp` package for compatible RustHost engines on different platforms, using a dedicated, versioned plugin interface and the existing capability model. Reuse the embedded Wasmtime runtime where practical. Native plugins remain supported for specialized system integration and workloads that benefit from native execution. This is a planned compatibility goal, not an implemented package format or runtime feature.

## If you get stuck

- **The command can't find RustHost or `first-site`.** Check that your terminal is in the folder with the program, and that the program and `first-site` are both there.
- **The browser shows a list of files.** Check that `index.html` is directly inside `first-site` and that your editor saved it with the `.html` extension. Some editors add `.txt` when saving plain text.
- **The browser can't connect.** Check that RustHost is still running and that you're using the `http://` address from the dashboard. If RustHost says port `8080` is already in use, add `--port 3000` to the start command and open `http://127.0.0.1:3000`.

For more help, see the [setup and troubleshooting guide](https://github.com/csd113/RustHost/blob/main/SETUP.md#troubleshoot) or the [operations reference](https://github.com/csd113/RustHost/blob/main/docs/operations.md). If you find a bug, use the [issue tracker](https://github.com/csd113/RustHost/issues) and include your OS, the output of `--version`, and what happened.

[Build from source](https://github.com/csd113/RustHost/blob/main/CONTRIBUTING.md#build-from-source) · [Release history](https://github.com/csd113/RustHost/blob/main/CHANGELOG.md) · [MIT License](LICENSE)
