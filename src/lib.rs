//! `RustHost`: a self-hosted static web server.
//!
//! This library exists for the `rusthost-engine` binary. Its public surface is
//! only what that binary calls; it is not a stable API.

mod admin;
mod app;
mod config;
mod console;
mod diagnostics;
mod error;
pub mod lifecycle;
mod logging;
pub mod management;
mod platform;
mod plugins;
mod runtime;
mod server;
mod site;
mod storage;
mod tls;
pub mod version;

pub use console::cleanup as restore_terminal;
pub use diagnostics::doctor::run_offline as run_doctor;
pub use diagnostics::report::DoctorReport;
pub use error::AppError;

/// Result alias carrying [`AppError`].
pub type Result<T, E = AppError> = std::result::Result<T, E>;

#[cfg(test)]
#[path = "../tests/unit/support.rs"]
mod test_support;
