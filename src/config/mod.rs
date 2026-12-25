//! # Config Module
pub mod defaults;
pub mod loader;
pub mod package;
use log::LevelFilter;
use rusthost_package::{container::ContainerLimits, units::parse_size};
use serde::{Deserialize, Deserializer, Serialize};
use std::net::IpAddr;
use std::num::NonZeroU16;
use std::path::PathBuf;

// ─── Log level ───────────────────────────────────────────────────────────────
/// Typed log-level value that serde deserialises directly from the TOML string.
///
/// Invalid values (for example `level = "verbose"`) are rejected during TOML
/// parsing with a clear serde error.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum LogLevel {
    Trace,
    Debug,
    Info,
    Warn,
    Error,
}
impl From<LogLevel> for LevelFilter {
    fn from(level: LogLevel) -> Self {
        match level {
            LogLevel::Trace => Self::Trace,
            LogLevel::Debug => Self::Debug,
            LogLevel::Info => Self::Info,
            LogLevel::Warn => Self::Warn,
            LogLevel::Error => Self::Error,
        }
    }
}

// ─── Serde helpers ────────────────────────────────────────────────────────────
/// Deserialise `bind` from a TOML string directly into `IpAddr`.
///
/// Invalid IPs are rejected while parsing the config file.
fn deserialize_ip_addr<'de, D: Deserializer<'de>>(d: D) -> Result<IpAddr, D::Error> {
    let s = String::deserialize(d)?;
    s.parse().map_err(serde::de::Error::custom)
}

/// Deserialise a size written with a unit, such as `"512 MiB"`.
fn deserialize_size<'de, D: Deserializer<'de>>(d: D) -> Result<u64, D::Error> {
    let text = String::deserialize(d)?;
    parse_size(&text).map_err(serde::de::Error::custom)
}

/// Accepted `response_idle_secs`: no shorter than the time for request headers,
/// and short enough that stalled visitors give back their connections.
pub const RESPONSE_IDLE_SECS: std::ops::RangeInclusive<u64> = 5..=3600;

// ─── Default value helpers (for serde + Config::default) ─────────────────────
// Numeric / bool / enum helpers are `const fn` (compile-time evaluable).
// String helpers are ordinary `fn` for maximum Rust version compatibility
// (`String::from` is not `const` in all MSRV versions).

const fn default_https_port() -> NonZeroU16 {
    match NonZeroU16::new(8443) {
        Some(v) => v,
        None => NonZeroU16::MIN,
    }
}
const fn default_http_port() -> NonZeroU16 {
    match NonZeroU16::new(8080) {
        Some(v) => v,
        None => NonZeroU16::MIN,
    }
}
const fn default_redirect_status() -> u16 {
    301
}
const fn default_max_connections_per_ip() -> u32 {
    16
}
const fn default_shutdown_grace_secs() -> u64 {
    30
}
const fn default_response_idle_secs() -> u64 {
    60
}
const fn default_true() -> bool {
    true
}

/// Server defaults
const fn default_server_port() -> NonZeroU16 {
    match NonZeroU16::new(8080) {
        Some(v) => v,
        None => NonZeroU16::MIN,
    }
}
const fn default_admin_port() -> NonZeroU16 {
    match NonZeroU16::new(9080) {
        Some(v) => v,
        None => NonZeroU16::MIN,
    }
}
const fn default_bind() -> IpAddr {
    IpAddr::V4(std::net::Ipv4Addr::LOCALHOST)
}
const fn default_max_connections() -> u32 {
    256
}

/// Site defaults
fn default_site_directory() -> String {
    String::from("site")
}
fn default_index_file() -> String {
    String::from("index.html")
}
fn default_favicon_path() -> String {
    String::from("favicon.ico")
}

/// Logging defaults
const fn default_logging_level() -> LogLevel {
    LogLevel::Info
}
fn default_logging_file() -> String {
    String::from("runtime/logs/rusthost.log")
}

/// Console defaults
const fn default_console_refresh_rate() -> u64 {
    500
}
const fn default_console_timestamps() -> bool {
    false
}

/// Identity default
fn default_instance_name() -> String {
    String::from("RustHost")
}

// ─── CSP level ───────────────────────────────────────────────────────────────
/// Preset Content-Security-Policy levels selectable in `settings.toml`.
///
/// | Level | CSP header sent | Use case |
/// |-----------|-----------------------------------------------------------|-------------------------------|
/// | `off` | *(none)* | Dev / any site, zero friction |
/// | `relaxed` | `default-src * 'unsafe-inline' 'unsafe-eval' data: blob:` | Sites with external CDNs |
/// | `strict` | same-origin only + inline scripts/styles | High-security deployments |
///
/// The default is `off` so pages render correctly out of the box.
/// Tighten once you know which external origins your site actually needs.
///
/// `Referrer-Policy: no-referrer` is always sent regardless of this setting.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum CspLevel {
    /// No `Content-Security-Policy` header is sent. The browser applies its
    /// own defaults. Recommended starting point — tighten once the site works.
    #[default]
    Off,
    /// Sends `default-src * 'unsafe-inline' 'unsafe-eval' data: blob:`.
    ///
    /// Permits resources from any origin, inline scripts/styles, `eval`,
    /// `data:` URIs, and blob URLs. Use when loading assets from external CDNs.
    Relaxed,
    /// Sends a same-origin-only policy with inline scripts and styles permitted.
    ///
    /// Policy: `default-src 'self'; script-src 'self' 'unsafe-inline';
    /// style-src 'self' 'unsafe-inline'; img-src 'self' data: blob:;
    /// font-src 'self' data:`
    ///
    /// Suitable for self-contained sites that serve all assets locally.
    Strict,
}
impl CspLevel {
    /// Return the literal CSP header value for this level, or an empty string
    /// when the level is [`CspLevel::Off`] (no header should be sent).
    #[must_use]
    pub const fn as_header_value(self) -> &'static str {
        match self {
            Self::Off => "",
            Self::Relaxed => "default-src * 'unsafe-inline' 'unsafe-eval' data: blob:",
            Self::Strict => {
                "default-src 'self'; \
                 script-src 'self' 'unsafe-inline'; \
                 style-src 'self' 'unsafe-inline'; \
                 img-src 'self' data: blob:; \
                 font-src 'self' data:"
            }
        }
    }
}

// ─── TLS config ──────────────────────────────────────────────────────────────
/// Top-level TLS configuration block (`[tls]` in `settings.toml`).
///
/// All fields default to off/safe values so existing configs with no `[tls]`
/// section continue to work identically (`TlsConfig::default()` → HTTP-only).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TlsConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default = "default_https_port")]
    pub port: NonZeroU16,
    #[serde(default)]
    pub redirect_http: bool,
    #[serde(default = "default_http_port")]
    pub http_port: NonZeroU16,
    pub manual_cert: Option<ManualCertConfig>,
}
impl Default for TlsConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            port: default_https_port(),
            redirect_http: false,
            http_port: default_http_port(),
            manual_cert: None,
        }
    }
}

/// Paths to a manually-managed certificate chain and private key
/// (`[tls.manual_cert]` in `settings.toml`).
///
/// Both paths are resolved relative to the data directory at runtime.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ManualCertConfig {
    pub cert_path: String,
    pub key_path: String,
}

/// A single URL redirect or rewrite rule, matched before filesystem resolution.
///
/// Example `settings.toml` entry:
/// ```toml
/// [[redirects]]
/// from = "/old-page"
/// to = "/new-page"
/// status = 301
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RedirectRule {
    /// Source URL path to match (exact match).
    pub from: String,
    /// Destination URL (may be a relative path or absolute URL).
    pub to: String,
    /// HTTP status code — 301 for permanent, 302 for temporary.
    #[serde(default = "default_redirect_status")]
    pub status: u16,
}

/// Limits for all plugins together (`[plugins]` in `settings.toml`). The limits
/// of one plugin are in that plugin's own settings.
///
/// The defaults are provisional until they have been measured.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct PluginsConfig {
    /// Jobs that run at the same time, calls between plugins not counted.
    #[serde(rename = "max_active_jobs")]
    pub active_jobs: u32,
    /// Jobs that wait for a free slot, for all plugins together. Neither jobs
    /// that run nor calls between plugins count.
    #[serde(rename = "max_queued_jobs")]
    pub queued_jobs: u32,
    /// Levels of plugins calling plugins below the first call.
    #[serde(rename = "max_call_depth")]
    pub call_depth: u32,
    /// Calls between plugins open at once for one first call.
    #[serde(rename = "max_nested_per_tree")]
    pub nested_per_tree: u32,
    /// Calls between plugins made in total for one first call.
    #[serde(rename = "max_calls_per_tree")]
    pub calls_per_tree: u32,
    /// Calls between plugins open at once in the whole instance. Twice
    /// `max_active_jobs` if not set.
    #[serde(rename = "max_nested_calls")]
    pub instance_nested_calls: Option<u32>,
}
impl Default for PluginsConfig {
    fn default() -> Self {
        let cores = std::thread::available_parallelism().map_or(2, std::num::NonZero::get);
        Self {
            active_jobs: u32::try_from(cores).unwrap_or(u32::MAX).max(2),
            queued_jobs: 50,
            call_depth: 4,
            nested_per_tree: 4,
            calls_per_tree: 64,
            instance_nested_calls: None,
        }
    }
}
impl PluginsConfig {
    pub fn nested_calls(&self) -> u32 {
        self.instance_nested_calls
            .unwrap_or_else(|| self.active_jobs.saturating_mul(2))
    }
}

/// The administration page (`[admin]` in `settings.toml`). It has a listener of
/// its own and is never part of the site.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct AdminConfig {
    pub enabled: bool,
    pub port: NonZeroU16,
    /// Any other address than a loopback one needs what
    /// [`crate::admin::policy`] asks for.
    #[serde(deserialize_with = "deserialize_ip_addr")]
    pub bind: IpAddr,
    /// Further names in the address bar of the browser, with a port if it is
    /// not [`Self::port`].
    pub hosts: Vec<String>,
}
impl Default for AdminConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            port: default_admin_port(),
            bind: default_bind(),
            hosts: Vec::new(),
        }
    }
}

/// Bounds for package files (`[packages]` in `settings.toml`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct PackagesConfig {
    #[serde(rename = "max_plugin_size", deserialize_with = "deserialize_size")]
    pub plugin_size: u64,
    #[serde(rename = "max_app_size", deserialize_with = "deserialize_size")]
    pub app_size: u64,
    #[serde(rename = "max_unpacked_size", deserialize_with = "deserialize_size")]
    pub unpacked_size: u64,
    #[serde(rename = "max_files")]
    pub files: u32,
    /// Largest expansion factor of one compressed file.
    #[serde(rename = "max_expansion")]
    pub expansion: u32,
    /// The administration page builds applications only from these folders and
    /// from those directly in them.
    pub build_folders: Vec<PathBuf>,
}
impl Default for PackagesConfig {
    fn default() -> Self {
        let limits = ContainerLimits::PLUGIN;
        Self {
            plugin_size: limits.compressed,
            app_size: ContainerLimits::APP.compressed,
            unpacked_size: limits.expanded,
            files: u32::try_from(limits.files).unwrap_or(u32::MAX),
            expansion: u32::try_from(limits.ratio).unwrap_or(u32::MAX),
            build_folders: Vec::new(),
        }
    }
}
impl PackagesConfig {
    #[must_use]
    pub fn plugin_limits(&self) -> ContainerLimits {
        ContainerLimits {
            compressed: self.plugin_size,
            expanded: self.unpacked_size,
            files: u64::from(self.files),
            ratio: u64::from(self.expansion),
        }
    }

    #[must_use]
    pub fn app_limits(&self) -> ContainerLimits {
        ContainerLimits {
            compressed: self.app_size,
            ..self.plugin_limits()
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    pub server: ServerConfig,
    pub site: SiteConfig,
    pub logging: LoggingConfig,
    pub console: ConsoleConfig,
    pub identity: IdentityConfig,
    /// URL redirect/rewrite rules evaluated before filesystem resolution.
    /// Declared as `[[redirects]]` array-of-tables in `settings.toml`.
    #[serde(default)]
    pub redirects: Vec<RedirectRule>,
    /// TLS / HTTPS configuration. All fields default to disabled so existing
    /// configs without a `[tls]` section are unaffected.
    #[serde(default)]
    pub tls: TlsConfig,
    #[serde(default)]
    pub plugins: PluginsConfig,
    #[serde(default)]
    pub packages: PackagesConfig,
    #[serde(default)]
    pub admin: AdminConfig,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServerConfig {
    /// Non-zero port number. `NonZeroU16` prevents port 0 at the type level:
    /// serde rejects a zero value during deserialisation.
    #[serde(default = "default_server_port")]
    pub port: NonZeroU16,

    /// Network interface to bind to. Parsed from TOML string at load time;
    /// an invalid IP address is rejected immediately.
    #[serde(default = "default_bind", deserialize_with = "deserialize_ip_addr")]
    pub bind: IpAddr,

    #[serde(default)]
    pub auto_port_fallback: bool,

    #[serde(default)]
    pub open_browser_on_start: bool,

    #[serde(default = "default_max_connections")]
    pub max_connections: u32,

    /// Maximum concurrent connections from a single IP address.
    ///
    /// Prevents a single client from monopolising the connection pool.
    /// When the limit is reached the connection is dropped at the TCP level —
    /// the OS sends a RST so no HTTP overhead is incurred.
    ///
    /// Must be ≥ 1 and ≤ `max_connections`. Validated in `loader.rs`.
    /// Defaults to 16, which is generous for browsers (typically 6–8 parallel
    /// connections) while preventing trivial single-client exhaustion attacks.
    #[serde(default = "default_max_connections_per_ip")]
    pub max_connections_per_ip: u32,

    /// Maximum time to allow active HTTP/HTTPS connections to drain during
    /// graceful shutdown before the process gives up and aborts remaining work.
    #[serde(default = "default_shutdown_grace_secs")]
    pub shutdown_grace_secs: u64,

    /// Seconds a visitor may take nothing of a response before the connection
    /// is closed. Every byte taken starts the time again. Also applies to
    /// visitors whom a plugin forwards.
    ///
    /// Must be within [`RESPONSE_IDLE_SECS`]. The default and the range are
    /// provisional.
    #[serde(default = "default_response_idle_secs")]
    pub response_idle_secs: u64,

    /// Content-Security-Policy preset. See [`CspLevel`] for available values
    /// (`"off"`, `"relaxed"`, `"strict"`) and the header each one sends.
    /// Defaults to `"off"` — no CSP header, maximum browser compatibility.
    #[serde(default)]
    pub csp_level: CspLevel,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SiteConfig {
    #[serde(default = "default_site_directory")]
    pub directory: String,

    #[serde(default = "default_index_file")]
    pub index_file: String,

    /// Favicon path, relative to the configured site directory.
    ///
    /// The path is resolved under the configured site directory and may not
    /// escape it. The default serves `./rusthost-data/site/favicon.ico` at
    /// `/favicon.ico`.
    #[serde(default = "default_favicon_path")]
    pub favicon: String,

    #[serde(default)]
    pub enable_directory_listing: bool,

    /// Seconds between automatic site rescans; zero disables them.
    #[serde(default)]
    pub rescan_interval_secs: u32,

    /// When `true`, directory listings and direct requests expose dot-files
    /// (e.g. `.git/`, `.env`). Defaults to `false` so hidden files are not
    /// accidentally served.
    #[serde(default)]
    pub expose_dotfiles: bool,

    /// When `true`, requests for paths that don't match any file are served
    /// `index.html` (with status 200) instead of a 404.
    /// Required for single-page applications with client-side routing
    /// (`React Router`, `Vue Router`, `SvelteKit`, etc.).
    #[serde(default)]
    pub spa_routing: bool,

    /// Optional custom 404 page path, relative to the site directory.
    /// When set and the file exists, it is served with status 404 for all
    /// requests that resolve to `NotFound`.
    #[serde(default)]
    pub error_404: Option<String>,

    /// Optional custom 500/503 page path, relative to the site directory.
    /// Served with status 503 when the server cannot fulfil the request due
    /// to internal errors.
    #[serde(default)]
    pub error_503: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LoggingConfig {
    #[serde(default = "default_true")]
    pub enabled: bool,

    /// Log level, parsed from a lowercase string (`"trace"` … `"error"`).
    /// Invalid values are rejected at config-load time.
    #[serde(default = "default_logging_level")]
    pub level: LogLevel,

    #[serde(default = "default_logging_file")]
    pub file: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConsoleConfig {
    #[serde(default = "default_true")]
    pub interactive: bool,

    #[serde(default = "default_console_refresh_rate")]
    pub refresh_rate_ms: u64,

    #[serde(default = "default_console_timestamps")]
    pub show_timestamps: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IdentityConfig {
    #[serde(default = "default_instance_name")]
    pub instance_name: String,
}

// ─── Default config ──────────────────────────────────────────────────────────
impl Default for Config {
    fn default() -> Self {
        Self {
            server: ServerConfig {
                port: default_server_port(),
                bind: default_bind(),
                auto_port_fallback: false,
                open_browser_on_start: false,
                max_connections: default_max_connections(),
                max_connections_per_ip: default_max_connections_per_ip(),
                shutdown_grace_secs: default_shutdown_grace_secs(),
                response_idle_secs: default_response_idle_secs(),
                csp_level: CspLevel::Off,
            },
            site: SiteConfig {
                directory: default_site_directory(),
                index_file: default_index_file(),
                favicon: default_favicon_path(),
                enable_directory_listing: false,
                rescan_interval_secs: 0,
                expose_dotfiles: false,
                spa_routing: false,
                error_404: None,
                error_503: None,
            },
            logging: LoggingConfig {
                enabled: default_true(),
                level: default_logging_level(),
                file: default_logging_file(),
            },
            console: ConsoleConfig {
                interactive: default_true(),
                refresh_rate_ms: default_console_refresh_rate(),
                show_timestamps: default_console_timestamps(),
            },
            identity: IdentityConfig {
                instance_name: default_instance_name(),
            },
            redirects: Vec::new(),
            tls: TlsConfig::default(),
            plugins: PluginsConfig::default(),
            packages: PackagesConfig::default(),
            admin: AdminConfig::default(),
        }
    }
}
