# RustHost

RustHost turns a folder of files on your computer into a website you can open in a browser. Give it your HTML, CSS, images, and JavaScript, and it serves those files at a web address while RustHost is running.

For example, you can preview a portfolio before putting it online and check that its pages, links, and images load.

**[Download RustHost](https://github.com/csd113/RustHost/releases/latest)** for Windows, macOS, or Linux. The ZIP includes a ready-to-run program, so you can [try it on your computer](#download-and-run) without installing Rust.

## Is RustHost right for my site?

RustHost serves **static sites**. These are sites made of files that are ready for the browser, such as hand-written pages, the finished output of a site generator, or a folder of PDFs and images. JavaScript can still run in the browser. If your site needs code to run on the server, a database, logins, or uploads, those need a separate service.

- **Preview on your own computer.** The quick start below uses `127.0.0.1`, an address that points back to the computer where you open it.
- **Share with other people.** For devices on your network, configure RustHost to listen on that network and allow connections through your firewall. A public website needs a way for internet traffic to reach the machine running RustHost. If you want a domain name, set up DNS records to point that name to the machine. RustHost can also publish a `.onion` address for people using Tor Browser. Keep private files outside the folder you serve. [Setup guide](https://github.com/csd113/RustHost/blob/main/SETUP.md)

## Privacy

RustHost does not log visitor IP addresses, forwarded addresses, request URLs, referrers, user agents, or Tor client, relay, circuit or stream details. Its HTTP/HTTPS access log records only the time, response status, and known response size. Requests through the built-in onion service do not produce access log entries. Connection limits may use an address in memory, and the dashboard's approximate visitor count uses memory-only keys. Neither is written to disk.

RustHost does not phone home: no telemetry, analytics, crash uploads, automatic update checks, or visitor data sent to the project. Tor makes the network connections needed to publish and serve the onion site when enabled; If you enable ACME, certificate issuance and renewal contact Let’s Encrypt. RustHost's privacy policy does not control reverse-proxy logs or anything your site's own HTML or JavaScript loads in a visitor's browser.

These guarantees apply to new records. Older installs may still have identifying information in existing or rotated logs. Review those files separately before sharing them.

## Download and run

### 1. Get the ZIP for your computer

On the [latest release page](https://github.com/csd113/RustHost/releases/latest), look under **Assets** for the ZIP ending in the suffix below. Extract it and open a terminal (PowerShell on Windows) in the folder containing `rusthost-cli` or `rusthost-cli.exe`.

| Computer | ZIP suffix |
| --- | --- |
| Windows with a 64-bit Intel or AMD processor | `windows-x86_64.zip` |
| Mac with Apple Silicon (Apple M-series) | `apple-silicon.zip` |
| Mac with an Intel processor | `macos-intel.zip` |
| Linux with a 64-bit Intel or AMD processor | `linux-x86_64.zip` |
| Linux with a 64-bit ARM processor | `linux-arm64.zip` |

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

Run the command for your system. Keep `--no-tor` for this preview. RustHost normally tries to publish a Tor address, even when the regular web address is local.

**macOS or Linux**

```sh
chmod +x ./rusthost-cli
./rusthost-cli --serve ./first-site --no-tor
```

**Windows (PowerShell)**

```powershell
.\rusthost-cli.exe --serve .\first-site --no-tor
```

### 3. Open your site

Leave RustHost running and open **[http://127.0.0.1:8080](http://127.0.0.1:8080)** in your browser. The terminal dashboard shows the address under **Endpoints**, and the browser should show **Hello from my first site!**

![RustHost's terminal dashboard showing HTTP listening on 127.0.0.1:8080 with Tor disabled](docs/images/terminal-dashboard.png)

![The sample site open in Chrome with the heading Hello from my first site!](docs/images/first-site-in-browser.png)

You can point `--serve` at an existing website folder instead of `first-site`. Press `R` in the dashboard to rescan the folder after changing site files, then refresh your browser. Press `Q` followed by `Y` to stop RustHost.

## What else can I do?

- **Keep a site and its settings together.** RustHost can create `rusthost-data/settings.toml` and a starter page at `rusthost-data/site/index.html`. Use this mode to keep the same settings across restarts. [Setup guide](https://github.com/csd113/RustHost/blob/main/SETUP.md#keep-your-site-and-settings-together)
- **Keep old links working.** Set a redirect to send visitors from an old address to its replacement, or set a custom page for missing files. RustHost can also serve the main page for sites whose JavaScript handles navigation. [Configuration reference](https://github.com/csd113/RustHost/blob/main/docs/operations.md#configuration-reference)
- **Choose how people connect.** Set up HTTPS for encrypted browser connections or share your site with Tor Browser users through a `.onion` address. [HTTPS setup](https://github.com/csd113/RustHost/blob/main/SETUP.md#enable-https) · [Tor setup](https://github.com/csd113/RustHost/blob/main/SETUP.md#use-tor)
- **Check on a site you leave running.** The terminal dashboard shows addresses, activity, and logs. With a settings file, you can run on a server or in a container without the dashboard and check whether RustHost is ready to serve requests. [Monitoring](https://github.com/csd113/RustHost/blob/main/docs/operations.md#monitoring-and-reloads) · [Docker setup](https://github.com/csd113/RustHost/blob/main/SETUP.md#use-docker)

## If you get stuck

- **The command can't find RustHost or `first-site`.** Check that your terminal is in the extracted folder and that the program and `first-site` are both there.
- **macOS says it can't verify the developer.** Check that the ZIP came from the project's Releases page and compare its SHA-256 checksum with the one attached to the release. [Apple's guidance on this alert](https://support.apple.com/en-us/102445)
- **The browser shows a list of files.** Check that `index.html` is directly inside `first-site` and that your editor saved it with the `.html` extension. Some editors add `.txt` when saving plain text.
- **The browser can't connect.** Check that RustHost is still running and that you're using the `http://` address from the dashboard. If RustHost says port `8080` is already in use, add `--port 3000` to the start command and open `http://127.0.0.1:3000`.

For more help, see the [setup and troubleshooting guide](https://github.com/csd113/RustHost/blob/main/SETUP.md#troubleshoot) or the [operations reference](https://github.com/csd113/RustHost/blob/main/docs/operations.md). If you find a bug, use the [issue tracker](https://github.com/csd113/RustHost/issues) and include your OS, the output of `--version`, and what happened.

[Build from source](https://github.com/csd113/RustHost/blob/main/CONTRIBUTING.md#build-from-source) · [Release history](https://github.com/csd113/RustHost/blob/main/CHANGELOG.md) · [MIT License](LICENSE)
