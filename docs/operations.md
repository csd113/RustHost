# Operations reference

[Home](../README.md) · [Setup](../SETUP.md) · [Development](../CONTRIBUTING.md) · [Build a RustHost application (.rha)](rha-agent-guide.md)

This page describes the engine alpha. The legacy v1.2.1 has [a reference of its own](https://github.com/csd113/RustHost/blob/v1.2.1/docs/operations.md).

Use the setup guide for common tasks. This reference covers deployment behavior and limits that matter when running a persistent service.

## Command line

| Argument | Purpose |
| --- | --- |
| `--data-dir <path>` | Use a specific data root; otherwise `rusthost-data` beside the executable |
| `--config <path>` | Read an alternative settings file; does not change the data root |
| `--serve <dir>` | Serve an existing folder with in-memory settings |
| `--port <n>` | Change the one-shot port; only valid with `--serve` |
| `--headless` | Disable the interactive dashboard |
| `doctor` | Check configuration and startup assumptions without serving |
| `-h`, `--help` | Print usage |
| `-V`, `--version` | Print version, profile, commit, and target |

The words `app`, `plugin`, `tor`, `source`, `package`, `job` and `admin` start management commands; see [Applications](#applications), [Plugins](#plugins), [Tor hosting](#tor-hosting) and [Administration page](#administration-page).

One-shot mode ignores managed settings (it warns if `--config` or `--data-dir` is also given), binds to `127.0.0.1`, enables directory listings, and disables file logging. It serves the chosen folder directly without creating the managed layout or a settings file.

## Configuration reference

Start with the generated `settings.toml`. The required top-level sections are `[server]`, `[site]`, `[logging]`, `[console]`, and `[identity]`; individual fields have defaults. `[tls]`, `[admin]`, `[plugins]`, `[packages]` and `[[redirects]]` are optional. A file containing only server and site sections is incomplete.

| Section | Settings |
| --- | --- |
| `server` | `bind`, `port`, `auto_port_fallback`, `open_browser_on_start`, `max_connections`, `max_connections_per_ip`, `shutdown_grace_secs`, `response_idle_secs`, `csp_level` |
| `site` | `directory`, `index_file`, `favicon`, `enable_directory_listing`, `rescan_interval_secs`, `expose_dotfiles`, `spa_routing`, `error_404`, `error_503` |
| `logging` | `enabled`, `level`, `file` |
| `console` | `interactive`, `refresh_rate_ms`, `show_timestamps` |
| `identity` | `instance_name` |
| `tls` | `enabled`, `port`, `redirect_http`, `http_port`, `manual_cert` |
| `tls.manual_cert` | `cert_path`, `key_path` |
| `admin` | `enabled`, `port`, `bind`, `hosts` |
| `plugins` | `max_active_jobs`, `max_queued_jobs`, `max_call_depth`, `max_nested_per_tree`, `max_calls_per_tree`, `max_nested_calls` |
| `packages` | `max_app_size`, `max_plugin_size`, `max_unpacked_size`, `max_files`, `max_expansion`, `build_folders` |

The [types and defaults](../src/host/config/mod.rs), [validation](../src/host/config/loader.rs), and [generated settings](../src/host/config/defaults.rs) define exact accepted values. Unknown fields are rejected. Restart for all settings changes.

Under `[site]`, use one folder name such as `site` or `pages` for `directory`. Keep it separate from `app-data`, `backups`, `plugins`, `runtime`, settings, log files and the TLS private key. RustHost checks the resolved paths before startup and rescan. If two missing paths have names that the filesystem might treat as identical, create the intended site directory first and keep private files elsewhere. Run `doctor` to diagnose a rejected location. A failed static rescan keeps the last valid snapshot. Incomplete file counts are marked partial and do not block a reload.

Standalone `--serve` rejects a recognized RustHost data directory and its private subfolders. When serving a parent directory, RustHost skips nested data roots in listings and refuses downloads from them. Point it directly at the intended public folder.

For non-HTML assets, a name like `site.9c30a1fe.css` requests one year of immutable caching. The token immediately before the extension must contain 8–16 hexadecimal characters including a letter, with a nonempty name before it. Change that token whenever you change the file. Names like `20240315.jpg` and `data.20260101.json` require revalidation.

Add exact-path redirects with array entries:

```toml
[[redirects]]
from = "/old-page"
to = "/new-page"
status = 301
```

Redirects run before filesystem lookup. Use `302` for a temporary redirect. Redirect destinations are validated. `server.bind` takes one IPv4 or IPv6 address; there is no separate dual-stack setting. There is no built-in Prometheus metrics endpoint.

## Monitoring and reloads

```sh
curl -i http://127.0.0.1:8080/health
curl -i http://127.0.0.1:8080/ready
```

`/health` returns `OK`. `/ready` returns `READY` after startup and active-directory checks succeed. For an application activated without a `public/` directory, readiness checks the application directory. That check never makes private files public. Use the HTTPS endpoint when HTTP redirects are enabled. Readiness does not prove that the site is reachable from outside or that the certificate is trusted.

The dashboard's Home, Logs, Doctor, Network, Site, Settings, Application, Tor, Plugins, Administration, and Help pages show runtime status. `M` opens the menu, `L` shows logs, `H` shows help, `O` opens the local URL, and `Esc` goes back. `Q` asks for shutdown confirmation. In headless mode use Ctrl+C or the service manager; Unix also supports SIGHUP for a site rescan.

The site does not depend on the terminal. If its window is paused, the dashboard waits and later shows the current state. If the terminal disappears on macOS or Linux, the dashboard closes and the server keeps running; stop it with SIGTERM, for example `kill <pid>`. On Windows, closing the console window ends RustHost. Use `--headless` for anything that should run in the background.

For a static site, `R` and SIGHUP prepare a new snapshot, including the favicon and custom error pages. Each request selects one complete generation, even on existing keep-alive connections. A failed root or error-page check keeps the previous generation. RustHost cannot undo external file changes. Retain old deployment directories until in-flight requests finish, and switch a stable symlink or equivalent when publishing a new tree. Editing files in place is not a filesystem snapshot.

For an application, the same controls reload the application and its public files. Manual and timed reloads share one schedule. Requests during a reload trigger at most one follow-up run. The next automatic interval starts when the work finishes.

RustHost's HTTP/HTTPS access log preserves the conventional field order, but stores only timestamps, status codes and known response sizes; client and request fields use placeholders. Opaque dependency records are suppressed at every log level. Existing active and rotated files are not retroactively anonymized. Reverse proxies and external logging are outside RustHost's control.

## Applications

An application is a site with code on the server. Its author compiles it to WebAssembly, and RustHost runs it in a sandbox: it gets no files, network, environment or programs of this computer, only what the [host API](../wit/app.wit) offers. One RustHost runs at most one application. The [Playground](https://github.com/csd113/RustHost-Apps/blob/main/playground/README.md) starts without plugins and lets you test approved operations. It comes as one package, an `.rha` file, or as a folder that you unpack in `site/` yourself.

**The site is static until you activate an application.** An `app.toml` in `site/` changes nothing by itself, and is then served like every other file.

```sh
rusthost-engine app install ./notes-0.1.0.rha
rusthost-engine app status
rusthost-engine app settings --set limits.max_upload="50 MiB"
```

Use the same `--data-dir` for each command and server start. Commands can work with a stopped instance or contact the running one over its local control socket. The console's Application page (`M`, then Application) and the [administration page](#administration-page) use the same management service.

On the Application page, press `P` to check a compiled folder or package, `B` to build and `I` to install. During review, scroll with the arrows or `j` and `k`. Use `T` to cycle through optional grants and Space to change the selected decision. `Y` approves and `N` backs out. If the package needs settings, use `S` and select a value with the arrows. Enter edits it, including hidden input for secrets. In settings, `D` asks to reset that value or clear the secret. Back on Application, use `A` to review again or `C` to discard a waiting package. The management actions are `U` for update, `G` for downgrade, `X` for removal and `D` for deleting retained data.

### Packages

For an installed application with an [approved release source](rha-agent-guide.md#optional-release-catalogue), choose **Check for updates** in browser administration. Compare the installed version with the latest compatible release and read its notes. **Download … for review** checks the archive and opens the same review as a local update. Neither action installs anything. Updates cannot change the source, even through a local package. Omit the source for an offline-only package.

The application stays online during review. After approval RustHost drains requests and jobs, applies migrations and checks startup before admitting traffic. During this interval the site can return 503. A failed candidate triggers recovery of the previous deployment. If recovery fails, leave the rollback files in place and check the application status and local log before retrying.

On **Plugins**, check the configured catalogues or upload a local package. Review the source, release notes, settings and grants before installing. **Restart** checks the installed plugin again. During replacement only that plugin is drained. Clients requiring it can be temporarily unavailable. RustHost checks the candidate before switching clients and restores the earlier package and private state on failure. Browser administration stays available. Update history shows the last 32 attempts and recovery messages for this engine session.

Local package operations work offline. Review the ID, version, content digest, signer, runtime, routes, task schedule, grants, plugin operations, migrations and any retained data. The package file you select is read without modification. A first installation and an update have separate controls.

| Topic | Behavior |
| --- | --- |
| `app install <file>` | Only into an empty site: nothing but the untouched starter page. Existing files are never replaced. RustHost checks a copy, shows who made the package, what it may do and which plugins it uses, and asks. The site stays as it is until you agree, and also if anything fails. Missing plugins are named, never installed for you. If only settings or secrets are missing, the package waits for ten minutes: set them with `app settings` and `app secret`, then run `app approve`. RustHost has to be running for that |
| Dropped file | One `.rha` file in an otherwise empty `site/` is found at the next start. Only a static package without an update source, handler, routes, tasks, capabilities or plugin requests qualifies for automatic installation. A handler alone requires approval. So does adopting earlier application data. For a waiting package, approve it with `app approve` or discard it with `app cancel`. With several files, an invalid one or other content, nothing changes and the log says why. Such a file is never served. After installation the original is in `runtime/app/imported/`. Cancellation leaves it in place for the next start. Move it out to prevent rediscovery. Dropping an archive into an installed application never updates it. The extra private file can cause a 503 on reload. Move it outside the site, reload, then use Update |
| `app update <file>` | Needs a higher version of the same application ID, from the same publisher. The name of the file does not matter. Shows new permissions, changes to the database and files that you edited. Optional parts that you refused before stay refused unless you add `--with <name>` |
| `app downgrade <file>` | Back to an older version, with a confirmation of its own. This also applies to data kept after removal. Use `app downgrade <file> --yes` for an unattended downgrade. Both versions must use the same database schema. Otherwise it is refused, because RustHost never reverses a migration |
| If a change fails | The old version, its database and its settings are back, also when RustHost or the computer stopped in the middle: the next start finishes or undoes the change before anything is served. Files that you added or changed in the new version until then are not in the restored site. They are in `runtime/app/removed/`, and the log names the folder. If they cannot be moved there, the site stays closed and nothing is deleted: `app status` says why, and `app approve` or a restart tries again. The copy of the database exists only during the change. It is no backup. A change that is complete is never undone. If files of yours could not be moved to `runtime/app/removed/` after it, the application keeps running, but nothing else can be changed until RustHost can read and move them: the log and every refused change say so |
| New required setting | If a newer version requires a setting without a default, the review says so and nothing changes. Add it to `app-data/<app-id>/settings.toml` and try again |
| Signatures | An unsigned package is installed after a warning. A signed one needs the publisher's full key once, with `--trust-key <key>` or when the console or page asks for it. After that, only packages with this signature can replace it or use its data |
| Your files | Files that you added or changed in the site folder are not deleted by an update or a removal. They move to `runtime/app/removed/`, and RustHost lists them |
| `app remove <id>` | Stops the application, takes its code away and brings the starter page back. Database, uploads, settings and secrets stay, and `app kept-data` lists them. Review the saved owner, publisher and schema before reinstalling. An unsigned package with the same ID has no proof of authorship |
| `app delete-data <id>` | After removal, review the retained data and type the exact ID to delete it permanently. A waiting review using those data must be cancelled first. There is no undo |
| Password | Removing and deleting ask for the password of the administration page every time, also when you are signed in there. An authorization covers one action on one ID and is consumed even if the typed ID is wrong. The commands require a terminal. A pipe, option, environment variable or `--yes` cannot supply the password |

For a dynamic application the developer supplies a compiled WebAssembly component. The host checks the imports and exports and makes the package without invoking a compiler toolchain or running application source. An inert static package needs no handler.

```sh
rusthost-engine package validate ./my-app
rusthost-engine package build ./my-app --out ./dist
rusthost-engine package inspect ./dist/my-app-1.0.0.rha
```

Use an output directory outside the input tree. The same input gives the same archive bytes. The package digest covers the checksum list. A SHA-256 of the archive covers the exact file transferred. Keep all deployment data and secrets outside the input folder, even under private paths such as `assets/`. For signing away from the server, see [rusthost-package](../crates/rusthost-package/README.md#signing).

### Reviewing plugin access

A local `.rha` carries declarations, never the plugins themselves. To stay offline, install trusted local `.rhp` files under Plugins, including any required dependencies, and enable them. A missing required part blocks approval.

Decline an optional part by name with `--without`. If an optional plugin and a permission share a name, use `--without plugin:files` or `--without capability:files` to decline just one. A plain `--without files` declines both. To grant a previously declined part on an update, use `--with` and qualify the name if both are optional.

Application review can also list compatible stable versions in previously checked, trusted catalogues. It shows the source and publisher and makes no network request. In the browser choose a source explicitly and use **Download and review** to see the plugin manager's separate plan. A catalogue match alone cannot establish which operations are available. After installation RustHost checks the application again and asks for its approval. In the console or CLI use the displayed plugin command, then review again. A package update that you leave to install a dependency may need to be selected again.

A changed publisher, source, version, capability or operation may need a fresh review. Under **Approved plugins**, the administration page shows compatibility with this application and links to indirect dependencies that need attention. The impact list shows approved operations and indirect users before restart, disablement or removal. If the application changes during a plugin installation review, review the updated impact before confirming again. A required failure returns 503 for the site, including its public files. Administration stays independent. Follow the link under **Approved plugins** to turn a plugin back on. Restore a compatible plugin, then use **Review application** if its identity or grant changed. For an optional feature previously declined, use **Review permissions** and select the grant. A fresh `app approve` from the CLI approves available optional requests unless you specify `--without`. Use `app approve --with <name>` to grant a declined part and keep other declines in place. Qualify the name if it matches both a plugin and a permission.

### Activation and operation

During an interrupted installation, keep the original directories, the deployment record and the entire rollback folder together. RustHost checks the directory identity and the database snapshot for that change. A moved folder on the same volume retains its identity. A copy onto a different filesystem may require recovery from a consistent backup. Permanent data deletion also requires the matching deletion record, directory and operation marker. Renaming an unrelated folder to look like a pending deletion does not authorize cleanup.

| Topic | Behavior |
| --- | --- |
| `app approve` | For a package that waits: shows it and installs it. For a folder that you unpacked, it closes the site first: every page answers `503`, also after a restart, until you agree or cancel. Then it checks the folder and shows its identity, capabilities, plugin operations and routes without forgery protection. `--without <name>` refuses an optional part |
| Active | Visitors get the declared routes and the files in `public/`, nothing else. Redirects from `settings.toml`, `/health` and `/ready` work as before. Tor hosting and other plugins see the same site |
| When it cannot run | Every page answers `503`, and `app status` names the reason: an invalid manifest, a required part you did not approve, a missing or disabled plugin, a failed migration, a damaged record. RustHost never falls back to showing the folder. `/health` and `/ready` speak only for RustHost and do not show it |
| Unpacked changes | `R`, SIGHUP or a restart reads the edited application. New requests for authority need another `app approve`. If startup fails, `app status` can show the newer approved version as unavailable even if it never served a page. Repair that version and reload, or use `app downgrade <file>` with a compatible package for an older version |
| Installed packages | Edits under `public/` can be reloaded. A changed handler, migration, manifest, private asset or checksum list fails verification against the approved digest and publisher. Preserve your edits, restore the approved files and reload, or install a reviewed update. To work as an unpacked application, remove the installed package first |
| `app cancel` | Discards a package that waits. An application that was installed from a package is not cancelled: use `app remove`. For one that you unpacked yourself: back to a static site. The folder is then public, with its handlers, migrations and private assets. RustHost asks for that separately, and `--yes` does not cover it: use `--publish-files`. To avoid it, move the folder away first |
| Data | `app-data/<app-id>/` holds database, files, settings and secrets. Cancelling and new versions keep it. RustHost checks the saved owner before using retained data. If the owner is missing or inconsistent, preserve the folder and restore its matching ownership record from a trusted copy before retrying |
| Migrations | Pending application SQL requires the database grant. Declining it blocks the migration. Core sessions and jobs do not give an application SQL access. Migrations run together while the site is closed. RustHost copies the database first, and refuses if the disk is known to have too little free space for that. If the free space cannot be determined, this check is skipped, and a copy that fails still leaves the database as it was. If one fails or RustHost is stopped in between, the database is as it was before. A changed migration that had already been applied is refused |
| Settings and secrets | `app settings`, and `app secret <name>`, which reads the value from the terminal or a pipe. New values apply to the next request. Both applications and plugins check saved secrets against their declared constraints. Each settings or secrets file must fit within 1 MiB, including comments |
| Plugins | An application calls only the operations you approved. An optional plugin that is missing makes those calls fail, not the application. Disabling a plugin that it requires asks first and then closes the site |
| Jobs and tasks | Kept in the database. After a stop, waiting work resumes and running work is marked failed. RustHost checks the current task declaration and permission on dispatch, including retries and follow-ups. A scheduled task that is still running skips its next turn. A job result stays available while its completion task waits or runs. Applications must save their own durable history |
| Logs | What the application writes goes to `runtime/logs/app.log`. RustHost adds no addresses, and cannot check what the application writes |
| Privacy | The application never learns a visitor's address, nor the cookies of RustHost |

All limits are yours to change with `app settings`. The defaults are provisional.

| `limits.` | Default | When it is reached |
| --- | --- | --- |
| `handler_time` | 5 s | The call ends with `503`. Counts the application's own code, not the time it waits for RustHost |
| `request_timeout` | 30 s | The call ends with `503`, and so does what it was waiting for. Does not count the upload |
| `handler_memory` | 64 MiB | The call ends with an error. Each request has its own memory |
| `max_concurrent_requests` | 32 | Further ones wait briefly, then get `503` |
| `max_upload` | 512 MiB | `413`. A route can set less |
| `max_file_storage`, `max_database` | 10 GiB, 1 GiB | The application gets an error; what is stored stays readable |
| `max_queued_jobs`, `max_active_jobs` | 50, 4 | A new job is refused, or waits |

The first start of an application compiles it, which can take a second and tens of MiB of memory for a large one. The result is kept in `runtime/app/cache/`, which you can delete while RustHost is stopped. A static site loads none of this.

## Plugins

Plugins are optional programs that add operations to RustHost. A website needs none, and none is installed or updated without your confirmation. See the [native SDK](../crates/rusthost-plugin/README.md) and [component author guide](rhp-agent-guide.md).

**A native plugin is not sandboxed.** It can do anything the account that runs RustHost can do. The installation shows how RustHost verified the publisher, what it declares and what it asks for. Install only what you trust.

A **portable component** shows `wasm32-wasip2` and its interface in the review. Check the declared operations, input and output slots and any request for `secure-random`. You can withhold an optional service. Calls that need it will fail. RustHost runs each invocation in Wasmtime with bounded memory, a deadline, no ambient file or network access and no inherited standard streams. Cancellation can interrupt even a busy guest. The compilation cache is private to `runtime/plugins/wasm/`. Process logs, child monitoring, worker threads and process restart rules below are specific to native plugins.

Every command works while RustHost runs, which then does the work itself, and also while it is stopped. `rusthost-engine --help` lists all of them. The console's Plugins page covers installing, updating, settings, switching and removing; sources, jobs and optional dependencies are managed on the command line.

```sh
rusthost-engine plugin install ./thing-0.1.0-aarch64-apple-darwin.rhp
rusthost-engine plugin list
rusthost-engine plugin settings thing --set limits.job_timeout="30 min"
rusthost-engine plugin call thing.convert --input source=photo.png --out ./converted
rusthost-engine plugin disable thing
```

| Topic | Behavior |
| --- | --- |
| Offline packages | `plugin install` takes one or more `.rhp` files in any order. A file-only review never downloads dependencies, even with cached offers. Supply missing files together or name a catalogue ID to request an online installation. Browser administration can review up to four uploaded files together in any order. For larger sets use the command line. Files in `plugins/` are listed as found and need approval |
| Official source | `plugin check-updates --source official` checks the latest stable catalogue from [RustHost-Plugins](https://github.com/csd113/RustHost-Plugins/releases). Review `plugin available` and run `plugin install <id> --source official`. RustHost checks the selected immutable release using GitHub’s public API and verifies the downloaded size and SHA-256. No login or signing key is required |
| Custom sources | `source add <owner/repo> --key <public key>` adds a publisher's signed catalogue. Compare the key with one from the publisher directly. RustHost contacts a source only for `plugin check-updates` and downloads |
| Unsigned local files, including offline copies of release assets | Need `--trust-unverified`, or a separate yes when asked. `--yes` does not cover it. Without a signature, only the very same package counts as known: any other one with the same ID, an update included, also needs `--reuse-data` before it gets the settings, secrets and state that exist |
| Publisher | Fixed by the first installation. A package from another publisher is refused, also under the same name |
| A custom publisher’s new key | `source change-key <name> --key <public key>` shows both keys and asks for confirmation once per source. No installation or update under the new key proceeds until you accept |
| Revoked keys | `source revoke-key <public key>`. Nothing signed with it is installed or updated any more, and accepting a successor does not change that. What is installed keeps running and is marked "signed by a revoked key" |
| Dependencies | Review the publisher, source, version range and operations. An optional install uses `--with <id>`. A later replacement still has to match the grant or an explicitly confirmed key change for that source |
| Updates | `plugin update` checks the new version by starting it. If that fails, the previous version, its settings and its state stay in use. If a new required setting is missing, disable the plugin, update it while disabled, set the value and enable it again. If it works, the version it replaced stays in `plugins/<id>/package.previous/`, and any older one is deleted. An update never installs an older version |
| Going back | `plugin install <id>@<version> --downgrade`, or the same with a package file. The plan shows both versions, the publisher, who else uses the plugin and settings that the older version does not know. `--yes` does not cover it. Another publisher, a revoked key, a plugin that needs the newer version, or settings that the older one rejects are refused. **RustHost cannot check whether the older version understands the plugin's state.** Disable the plugin and copy `plugins/<id>/state/` first. The older version is tried on a copy: if it does not start, version, settings and state are as before. Once it runs, only your own copy brings the old state back |
| Settings | In `plugins/<id>/settings.toml`, kept when a plugin is updated or removed. Limits have the prefix `limits.`. New values apply to the next job unless a restart is asked for. A persistent plugin reads secrets and `limits.worker_threads` at startup. Each save tells you if any saved change still needs a restart. To apply it, run `plugin restart <id>`. If an upgrade rejects a saved setting, use `plugin settings <id> --reset <key>` to clear that override and review the upgrade again. This also works when the installed package is damaged. `--reset-all` clears all saved settings and limits |
| Status | `plugin show <id>` prints what a persistent plugin reports about itself, and, while it is not running, why it ended. RustHost does not check these reports: they do not prove that anybody outside can reach something |
| Secrets | `plugin secret <id> <name>` reads the value from the terminal or a pipe and stores it in `secrets.toml`. It is never shown again |
| Removal | `plugin remove` keeps settings, secrets and state. `plugin delete-data` deletes them |
| Crashes | A crash ends the calls of that process only. A persistent plugin restarts after growing delays, at most five times in ten minutes, and then waits for `plugin restart` |
| Operator jobs | `job list`, `job cancel <number>`, `job retry <number>` and Overview manage work started by `plugin call`. Application status shows an aggregate count. The application authenticates its own users and controls access to individual jobs, files and history |
| Cancellation | A call has five seconds to acknowledge cancellation. RustHost then stops an unresponsive on-demand worker. A persistent worker that answers a health check keeps its slot until the late reply or exit. A nested call still counts against its tree and instance limits during that time |
| Monitoring | Off by default. In **CPU and memory use**, or with `plugin monitor <id> on`, sample the plugin and its children. The page shows current use, five-minute peaks and effective worker and job limits. A saved worker limit can differ until restart. `plugin report <id>` prints a report without personal names, paths or addresses. Only you decide whether to share it |
| Logs | Standard error of a plugin goes to `runtime/logs/plugins/<id>.log`. RustHost cannot check what a plugin writes there |

Only one RustHost can use a data directory. A second one stops with an explanation.

Keep the installed package and the private launch copies in `runtime/plugins/run/` under the operator’s control. RustHost verifies a separate copy before first use and checks the generation again on later launches. Native programs run with the operator’s privileges. File permissions and identity checks cannot isolate a hostile process with the same account.

If the plugin store or `runtime/plugins/sources.toml` cannot be read, the administration page, application controls and independent sites remain available. A required plugin that cannot run keeps its application closed. Restore the damaged state from a trusted copy and restart. RustHost does not reset trust or accept a new signed package when revocations cannot be checked.

## Tor hosting

RustHost has no Tor code. The optional Arti plugin, `rusthost-arti`, publishes the same public site at a `.onion` address. It is a separate program with its own version and updates. [Setup](../SETUP.md#publish-the-site-over-tor) describes the installation.

If there is no compatible official Arti release for your platform, the recommended installation stops. It never falls back to another source. For a custom source, use `plugin check-updates --source <name>` and then `plugin install rusthost-arti --source <name>`. A local `.rhp` can be installed offline through the same plugin manager.

| Topic | Behavior |
| --- | --- |
| Installation | `tor install`, setup, the Tor page and browser administration select the newest compatible stable release offered by the official source. Skipping makes no request. Installation requires your confirmation. `N` in the console or Ctrl+C ends a download |
| Status | `tor status` tells whether the plugin is installed and enabled, its version, state and address. `published` is what the plugin reports. RustHost does not visit the address, so it is no proof that visitors reach the site |
| Starting | During a live installation, update or restart, the page shows connection progress when Arti reports it. After protocol negotiation RustHost allows up to three minutes for a private ingress service to finish starting. This timeout is provisional. The public HTTP and HTTPS listeners remain independent. During startup and rollback you can change settings or restart unrelated plugins. Wait for the current operation to finish before making another change to the same plugin or its dependencies |
| States | `starting`, `running`, `bootstrapping`, `publishing`, `published`, `reconnecting`, `stopping`, `stopped`, `failed`. An address that is shown before `published` does not work yet |
| Management | The plugin is `rusthost-arti` in every `plugin` command: `enable`, `disable`, `restart`, `settings`, `update`, `remove`. The Tor page has the same actions |
| Identity | The private key is in `plugins/rusthost-arti/state/`. Restarts, disabling, updates and removal keep it, and with it the address. `plugin delete-data` deletes it for good |
| What visitors reach | The public site only. The plugin gets a private connection that leads nowhere else |
| Failures | HTTP, HTTPS and all commands go on working. `tor status` shows the reason, and `plugin restart rusthost-arti` tries again |
| Compatibility | A package names its platform and plugin protocol versions; this RustHost uses protocol 1. Others are refused before anything changes |

## Exposure and HTTP behavior

The default HTTP bind is loopback. Use firewall rules for public HTTP/HTTPS and put an authentication service in front if needed. RustHost has no accounts or access-control layer for a static site. An application brings its own.

Keep sensitive content outside the site root. Dotfiles are blocked by default, including hidden symlink targets; path and favicon containment checks do not make a directory writable by hostile local users safe. Managed sites serve only regular files with a single hard link. This also applies to favicons, precompressed files and custom error pages. A package dropped at the site root stays private even if a fallback or alias selects it. Ancestor replacement by a local writer remains a filesystem race boundary.

Forwarded client addresses are ignored. CSP defaults to `off`; `relaxed` permits external resources and eval, while `strict` uses same-origin resources but still permits inline scripts/styles. `Referrer-Policy: no-referrer` is always sent.

Files support GET, HEAD, and OPTIONS. An application route also takes the methods it declares. RustHost reads all `Accept-Encoding` fields and checks for fresh `.br` and `.gz` sidecars in preference order. Live compression is available for compressible files of at least 1 KiB. When all encoders are busy, RustHost can send the original file if the client accepts it. If the client rules out all available representations, the server returns `406` with no body. Metadata ETags are not proof of byte identity: `If-Range` conservatively returns full content, and HEAD ignores ranges. Keep sidecars synchronized with their source files.


## Administration page

A page for your browser that shows the state of RustHost and manages the application, plugins, sources and Tor hosting. It does the same as the commands and the dashboard, through the same service, so you can mix them.

Open `http://127.0.0.1:9080` on the computer that runs RustHost. The dashboard's Administration page and `admin status` show the address. The first username and password are both `admin`. They work only on this computer. Change them, because any program and user here could use them too.

| Topic | Behavior |
| --- | --- |
| Separate from the site | It has its own port, connections, account and sessions. Neither the site, HTTPS nor Tor leads to it, and visitors' accounts of an application do not work here. If it cannot start, the site runs on and the page is tried again every 15 seconds; `admin status` names the reason |
| Requests it answers | Only those that name this page as their host. Every change must also come from this page itself. Add further names under `[admin] hosts` if you open it by another name |
| Sign-in | The password is stored as an Argon2id hash in `runtime/admin/`. Before binding a private network address, RustHost checks the saved account and verifies that the password has changed. A nonlocal sign-in with the factory password always fails. After ten attempts within five minutes from one address, further ones are refused for a while. A session ends after 60 minutes without use, after 12 hours, and when RustHost stops. An open page counts as use |
| Changing it | Under Account, or with `admin set-login <username>`, which reads the password from standard input. Both sign everybody else out |
| Locked out | Run `admin set-login <username>` on that computer. `admin reset-login` returns to `admin` / `admin` instead, and touches nothing else. Those work only if `[admin] bind` is a loopback address such as `127.0.0.1`. With any other `bind`, nobody can sign in after a reset, not even on that computer, and the page does not start again after a restart. To get back in, run `admin set-login <username>`, or set `bind = "127.0.0.1"` and restart |
| Several instances | Each uses its own `port`, and you can be signed in to all of them in one browser. Browsers send cookies to every port of a computer, so the page also needs a second secret that only its own address can read |
| Lost connection | An action that has begun goes on. The page asks again for about two minutes, and after a reload it finds what still runs or what ended within the last ten minutes. It never sends an action or a file a second time by itself |
| Charts | CPU and memory of the RustHost process during the last five minutes. Readings stay in memory and are measured only while somebody is signed in. If sampling stops, the charts show that the current reading is unavailable. Plugins are separate processes; watching one is off until you switch it on in its details |
| Storage | Signed-in viewers share one measurement every minute. **Arti cache** counts regular files in `plugins/rusthost-arti/state/cache/` within the **Plugins** total, even when Tor is off. It excludes identity and other state. The application database and files, including uploads, appear separately. Folder totals skip links and show a lower bound after 100,000 entries. An unreadable location shows as unknown |
| Plugin recovery | Expand a plugin to see its last restart and failure when known. If a detail request fails, use **Retry details**. If the plugin failed to load, correct its files and choose **Restart**. For a disabled plugin, switch it on to reload the corrected files. A failed catalogue check marks the retained offers stale until a successful check in this session |
| Files | A package that you drop on the page stays on this server, and is checked and reviewed like any other. It is deleted when it was installed or when you cancel, and otherwise after ten minutes. The page cannot name or open other files of the server |
| Application packages | With an empty site, drag one `.rha` onto the page, choose a file or skip for now. If the first package lacks settings or secrets, use **Application settings and limits** and **Review package** to check the staged copy again. After installation only management actions are offered. Data deletion has a separate control after removal |
| Building packages | Off until you allow it, because it reads folders of the server. List them in `settings.toml`, `[packages] build_folders = ["/home/me/apps"]`, and restart. The page then offers the applications in these folders and directly below them, builds a package and sends it to your browser. Checking a file works without this |

![The review of an application update, in the dark theme](images/admin-app-update-dark.jpg)

![A plugin with an invalid setting alongside a ready plugin in the dark theme](images/admin-plugins-dark.jpg)

![Details and editable settings of a locally installed test plugin](images/admin-plugin-settings-dark.jpg)

Before any plugin is installed:

![Empty plugin lists and the installation options for Backup and Arti](images/admin-empty.jpg)

On a narrow screen everything is in one column:

<img src="images/admin-mobile.jpg" alt="The overview on a phone, light theme" width="280"> <img src="images/admin-mobile-dark.jpg" alt="Installed plugins on a phone, dark theme" width="280">

### From another computer

**Use an SSH tunnel or a VPN to the server and leave the settings as they are.** Run this on your own computer, then open `http://127.0.0.1:9080` there:

```sh
ssh -L 9080:127.0.0.1:9080 you@server
```

RustHost can also listen on an address of a private network, such as `192.168.1.10`. That needs all of this:

1. A certificate for that address or name, under `[tls.manual_cert]`, and `enabled = true` under `[tls]`. The page is then available over HTTPS only.
2. A password other than `admin`, set on the server before: `rusthost-engine admin set-login <username>`.
3. `bind` under `[admin]`, and the name you use in `hosts` if it is not the address itself. Then restart.

A private network protects the connection; it does not replace the sign-in. Public addresses, `0.0.0.0` and `::` are refused. RustHost never opens a firewall or router port. Do not put the page behind a public proxy.

To switch the page off, set `enabled = false` under `[admin]` and restart.

## Resource limits

| Resource | Limit / behavior |
| --- | --- |
| Connections | Default 256 total, 16 per IP; HTTP and HTTPS share admission capacity |
| Shutdown | 30-second grace for connections to finish |
| Request headers | Five-second deadline and 16 KiB request buffer |
| TLS handshake | Ten seconds |
| Wait for the next request on an open connection | Five seconds |
| Response inactivity | 60 seconds without a byte taken (`[server] response_idle_secs`, 5 to 3600, provisional), also for visitors behind a plugin. Each stalled visitor keeps one of the connections above that long |
| Total connection lifetime | 24 hours, even with continuing trickle traffic |
| HTTP redirect write | Ten seconds |
| Site statistics | Up to 64 directory levels, one million entries and 4,096 pending directories. A limit or unreadable entry marks the counts as partial. Hosting continues for accessible files. |
| Directory listing | At most 512 entries |
| Logs | Rotated at 100 MiB with five backups. If rotation or writing fails, lines are dropped, retried about once a second, and reported on standard error and in the console log view |
| Access logs / display / key input | Bounded queues of 4,096 records / 1,000 messages / 64 keys |
| Certificate and key files | At most 1 MiB each |
| Administration page | 64 connections of its own, 32 per address; 20 seconds for the head of a request, ten for its JSON body, 30 without a byte of an uploaded file, 60 without a request on an open connection, and at most three seconds of the shutdown grace |
| Plugin jobs | One per plugin and one per CPU core in total, at least two; others wait, at most 50 for all plugins together (`[plugins] max_queued_jobs`, at least 1), and further ones are refused. Ten minutes and 4 GiB of output per job |
| Plugin requests | Two at a time per plugin, ten seconds each; never queued |
| Calls between plugins | Four levels, four open at once and 64 in total for one first call |
| Application | See its own table under [Applications](#applications) |
| Plugin messages | 1 MiB; larger data travels as files |

## Persistence and backup

### Backup & Restore in web administration

Backup is optional. Static hosting and application update rollback work without it. Sign in to the separate administration page and open **Backup & Restore**. Use **Plugins → Install from a file** for a trusted [Backup package using the operator SDK](../crates/rusthost-plugin/README.md#operator-backup). Review the permissions and enable it. RustHost refuses workers without the coordinated handshake.

1. Choose **Open backups**. Check the site, application data, destination and recovery status. The default private destination is `rusthost-data/backups/`. To use an existing private folder outside the data directory, open **Plugin settings → Settings and limits** and set the destination. Refresh the backup list after changing it.
2. Choose **Create backup** for the current site and its data, or select one application's data alone. Static hosting can continue. A selected running application returns 503 while RustHost drains work, closes SQLite and waits for Backup. RustHost attempts to resume the application even after cancellation or failure. Avoid manual edits during the job.
3. **Inspect** reads the archive description. **Verify** checks the contents and digests. Review the scope, publisher, plugin versions and sensitive contents. The archive does not record the original engine version. Checksums detect damage but cannot establish trust in the source.
4. To move a site, install and enable Backup on the destination RustHost, open backups there, privately copy the trusted `.tar` into its destination and choose **Refresh**. Install any required plugins separately. For a data-only restore, check the application and publisher on the destination.
5. Choose **Restore…** and select any settings or identities you want to replace. **Verify and preview** shows what will be set aside, which secrets will be used and which plugins are missing. Check the server address, ports and site directory before restoring settings. Re-enter the administrator password to approve this specific preview once. Changing the archive or options requires a new preview. A page reload can reconnect to progress but never submits a restore.

**Archives are unencrypted.** They can contain private records, uploads and configuration. Application secrets, TLS keys and Tor onion identity are separate, unchecked creation options. Anyone with the onion identity can impersonate the service. Protect the destination, copies and retained previous data with owner-only access. Keep them outside every served folder. The managed site cannot use `backups` as its directory. Standalone `--serve` cannot discover another server's external destinations.

Restoring server and plugin settings, TLS or onion identity requires selecting each on restore. An archive containing application secrets supplies them on restore. Without them, Backup keeps current application secrets where available. Keep the old onion service offline before starting its identity on another host.

### Downtime and recovery

Restore, recovery and creation with onion identity pause all hosting, including Tor. The administration listener, session and instance lock stay in place. RustHost drains hosting and application work, stops plugin services, runs Backup and checks recovery before restarting hosting. Cancellation is a request. The plugin can stop staging before exchange. Once exchange begins, wait for the final outcome.

Check both **File exchange complete** and the hosting result. The source archive remains available. Previous data stays under the displayed `backups/replaced-…` folder in the data directory. Restored hosting settings apply on resumption. The current admin listener, console, logging and allowed build folders stay in effect until a full process restart. Check the saved settings before that restart. If the application is unavailable, check **Application** and required plugins before allowing traffic.

If interrupted, preserve `runtime/app/restore.toml`, the Backup state and all staged and replaced files. **Run recovery** asks Backup to settle any exchange and retries hosting. It reports `rolled-back`, `completed` or `nothing-to-do` separately from activation. If a port is busy, free it before retrying. Never delete a journal to reopen the site. Startup also checks for pending recovery with the same approved, enabled package before serving.

For headless use, keep using `rusthost-engine plugin call rusthost-backup.<operation>`. Preview before restoring and supply the reviewed options and confirmation. Stop the server before restore, recovery or creation with onion identity. Use the same `--data-dir` and `--config` for each command and restart. If automatic recovery prevents startup, correct the reported problem while stopped and run `rusthost-engine plugin call rusthost-backup.recover`. Check startup messages and `rusthost-engine app status` after restarting.

### Manual copies

Stop the instance and back up the whole data directory. Treat everything in `runtime/tls/` as secret. `plugins/<id>/secrets.toml` and `plugins/<id>/state/` are secret as well. So are `runtime/admin/` and all of `app-data/`. An application's database consists of up to three files that belong together, which is one more reason to stop RustHost first.

Development TLS stores the certificate and key together in `runtime/tls/dev/self-signed.pem`. Renewal retains `self-signed.previous.pem`. A missing or malformed certificate bundle without a valid recovery pair requires operator repair; it is not silently replaced.

Settings and development TLS bundles use atomic publication. Defaults do not overwrite existing files. Manual certificates are validated and read, not rewritten.

In directories under `runtime/`, RustHost reserves `.rusthost-persist.lock` and `.rusthost-persist.tmp`. Never remove the lock file while RustHost uses that directory. A later cooperating writer cleans abandoned staging files after acquiring the lock. A failed sync after rename means durability is unconfirmed; it does not guarantee the old file is still visible.

Unix writes sync file contents and directory metadata. These guarantees depend on filesystem support; default creation needs hard links. Windows file flushing is retained, but power-loss durability of rename/directory metadata is not established. Logs are best-effort diagnostics: crashes may lose buffered records, and rotation is not a multi-file transaction.

### Databases and formats

RustHost itself has no database. Each application has one, `app-data/<app-id>/database.sqlite`, with the application's own tables and those of RustHost, whose names start with `_rusthost_`. If these are not as this RustHost expects them, the application does not start and the file is left unchanged. There is no conversion between unreleased versions of the engine.

`settings.toml`, and the file of the same name of each plugin, are the only formats operators edit. Unknown or invalid settings stop startup with a message for each problem, and the file is left unchanged. A certificate or key that cannot be read is also reported, never replaced.

## Known limitations

- **Filesystem and OS stalls:** cancellation cannot force a blocked synchronous syscall or filesystem worker to finish. Power-cut, disk-full, ACL, symlink-race, and platform-specific recovery behavior require deployment-specific testing.
- **Media plugins.** The [Playground](https://github.com/csd113/RustHost-Apps/blob/main/playground/README.md) and [Media Workshop](https://github.com/csd113/RustHost-Apps/blob/main/media-workshop/README.md) use separately installed native Image and Transcode packages. Development acceptance used unsigned builds on Apple Silicon. Official distribution, other native targets and codec licensing review remain separate. The portable application contains no codecs. A missing required Image plugin closes Media Workshop, including its assets. Missing optional Transcode blocks only new video conversions. [Recovery and settings](https://github.com/csd113/RustHost-Apps/blob/main/media-workshop/README.md#settings-jobs-and-recovery)
- **Validation scope:** compiler/build checks and isolated release probes do not establish public reachability or production throughput. See [Contributing](../CONTRIBUTING.md) for current checks and dependency exceptions.

Superseded migration plans and audit narratives were removed from the working tree. Their historical evidence remains in Git history; [CHANGELOG.md](../CHANGELOG.md) retains release history. This page describes current operational constraints without treating old test runs as current coverage.
