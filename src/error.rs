//! The application error type.
//!
//! Most variants hold finished text for the operator, because the causes come
//! from many libraries and nothing in `RustHost` branches on them.

/// Anything that stops startup or ends the server.
#[non_exhaustive]
#[derive(Debug, thiserror::Error)]
pub enum AppError {
    /// The settings could not be read, or do not describe a usable site.
    #[error("Config load error: {0}")]
    ConfigLoad(String),

    /// The settings file is well-formed but has invalid values, one message for
    /// each. Never empty.
    #[error("settings.toml has {} error(s):\n  • {}", .0.len(), .0.join("\n  • "))]
    ConfigValidation(Vec<String>),

    #[error("Log init error: {0}")]
    LogInit(String),

    #[error("failed to bind {listener} on {addr}: {source}")]
    ServerBind {
        listener: &'static str,
        addr: std::net::SocketAddr,
        source: std::io::Error,
    },

    /// A service failed to start or stopped by itself.
    #[error("Server startup error: {0}")]
    ServerStartup(String),

    #[error("Console error: {0}")]
    Console(String),

    #[error("TLS error: {0}")]
    Tls(String),

    /// Prefer a variant that says what was being done.
    #[error(transparent)]
    Io(#[from] std::io::Error),
}
