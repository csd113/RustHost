//! `RustHost`: a self-hosted static web server with a built-in onion service.
//!
//! This library exists for the `rusthost-cli` binary. Its public surface is
//! only what that binary calls; it is not a stable API.

mod config;
mod console;
mod diagnostics;
mod error;
pub mod lifecycle;
mod logging;
mod platform;
mod runtime;
mod server;
mod site;
mod storage;
mod tls;
mod tor;
pub mod version;

pub use console::cleanup as restore_terminal;
pub use diagnostics::doctor::run_offline as run_doctor;
pub use diagnostics::report::DoctorReport;
pub use error::AppError;
pub use platform::terminal;

/// Result alias carrying [`AppError`].
pub type Result<T, E = AppError> = std::result::Result<T, E>;

#[cfg(test)]
#[path = "../tests/unit/support.rs"]
mod test_support;
