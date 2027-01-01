//! # Config Defaults

use crate::Result;
use std::path::Path;

const DEFAULT_SETTINGS: &str = r#"# ─── RustHost Configuration ──────────────────────────────────────────────────
# Automatically generated on first run. Edit freely, then restart RustHost:
# pressing [R] in the dashboard reloads the site but not this file.
# ─── [server] ─────────────────────────────────────────────────────────────────

[server]
# TCP port for the local HTTP server.
port = 8080

# Network interface to bind to.
# "127.0.0.1" — localhost only (default, recommended)
# "0.0.0.0"   — reachable from LAN (use with care)
bind = "127.0.0.1"

# Fail startup if the configured port is unavailable.
# This is safer for production because firewalls, reverse proxies, and monitors
# keep pointing at the configured port instead of a surprise fallback.
auto_port_fallback = false

# Open the system default browser at startup.
open_browser_on_start = false

# Maximum concurrent HTTP connections.
max_connections = 256

# Grace period for active HTTP/HTTPS requests during shutdown.
shutdown_grace_secs = 30

# Seconds a visitor may take nothing of a response, for example on a slow or
# paused download, before the connection is closed (5 to 3600). Each one keeps a
# connection of max_connections that long.
response_idle_secs = 60

# Content-Security-Policy preset:
# "off"     = no CSP header; best compatibility while setting up.
# "relaxed" = allows any origin, inline scripts/styles, eval, data:, and blob:.
# "strict"  = same-origin assets; inline scripts/styles allowed for simple static sites.
csp_level = "off"

# ─── [site] ───────────────────────────────────────────────────────────────────

[site]
# Site root relative to ./rusthost-data/
directory = "site"

# File served for directory requests.
index_file = "index.html"

# Favicon file under ./rusthost-data/site/.
# /favicon.ico serves this file by default.
favicon = "favicon.ico"

# Show directory listing instead of index_file.
enable_directory_listing = false

# Seconds between background site rescans. Zero disables scheduled rescans.
rescan_interval_secs = 0

# ─── [logging] ────────────────────────────────────────────────────────────────

[logging]
enabled = true
# One of: trace, debug, info, warn, error
level = "info"

# Log file relative to ./rusthost-data/
file = "runtime/logs/rusthost.log"

# ─── [console] ────────────────────────────────────────────────────────────────

[console]
# Interactive dashboard (set false for headless/systemd).
interactive = true

# Dashboard refresh rate (ms, minimum 100).
refresh_rate_ms = 500

# Show HH:MM:SS timestamps in the log view.
show_timestamps = false

# ─── [identity] ───────────────────────────────────────────────────────────────

[identity]
# Dashboard header name (max 32 characters).
instance_name = "RustHost"

# ─── [tls] ────────────────────────────────────────────────────────────────────

[tls]
# Enable HTTPS listener (plain HTTP continues unless redirect_http = true).
enabled = false

# HTTPS port (default 8443; use 443 for production).
port = 8443

# Redirect every HTTP request to HTTPS (301).
redirect_http = false

# Plain HTTP port used by the redirect listener when redirect_http = true.
# The file-serving HTTP listener is not started in redirect mode, so the
# default can match [server].port.
http_port = 8080

# HTTPS uses this certificate, or a self-signed one that browsers warn about.
# RustHost does not request or renew certificates. Both paths are relative to
# ./rusthost-data/. Uncomment all three lines to use them.
# [tls.manual_cert]
# cert_path = "runtime/tls/manual/fullchain.pem"
# key_path = "runtime/tls/manual/privkey.pem"

# ─── [admin] ──────────────────────────────────────────────────────────────────

[admin]
# The administration page, on a listener of its own. It is never part of the
# site, HTTPS or Tor. Open it on this computer: http://127.0.0.1:9080
enabled = true
port = 9080

# Keep this address and use an SSH tunnel or a VPN to manage a server from
# elsewhere. An address in your private network is accepted only with
# [tls] enabled = true, [tls.manual_cert], and another password than admin:
# rusthost-engine admin set-login <username>. A public address, 0.0.0.0 and ::
# are refused.
bind = "127.0.0.1"

# Further host names in the address bar of your browser, such as "server.lan".
hosts = []

# ─── [plugins] ────────────────────────────────────────────────────────────────

[plugins]
# Limits for all plugins together. Limits of one plugin are in
# ./rusthost-data/plugins/<plugin>/settings.toml.
# Jobs that run at the same time. Default: the number of CPU cores, at least 2.
# max_active_jobs = 4

# Jobs that wait until one of them ends, for all plugins together, at least 1.
# Further jobs are refused. Jobs that run and calls between plugins do not count.
# max_queued_jobs = 50

# Limits for plugins that call other plugins: levels, calls open at once and
# calls in total for one job, and calls open at once in the whole instance
# (default: twice max_active_jobs).
# max_call_depth = 4
# max_nested_per_tree = 4
# max_calls_per_tree = 64
# max_nested_calls = 8

# ─── [packages] ───────────────────────────────────────────────────────────────

[packages]
# Largest package files that are accepted.
# max_plugin_size = "1 GiB"
# max_app_size = "512 MiB"
# max_unpacked_size = "2 GiB"
# max_files = 20000
# max_expansion = 200
# The administration page may build applications from these folders and from
# those directly in them. The command line can use any folder.
# build_folders = ["/home/me/apps"]
"#;

/// Write the default `settings.toml` **only if it does not already exist**.
///
/// Parent directories are created automatically.
///
/// # Errors
///
/// Returns [`crate::AppError::Io`] on any filesystem error.
pub fn write_default_config(path: &Path) -> Result<()> {
    crate::platform::storage::files::publish_new(path, DEFAULT_SETTINGS.as_bytes())?;
    Ok(())
}

#[cfg(test)]
#[path = "../../tests/unit/config/defaults.rs"]
mod tests;
