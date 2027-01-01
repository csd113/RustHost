//! `RustHost`: a self-hosted static web server.
//!
//! This library exists for the `rusthost-engine` binary. Its public surface is
//! only what that binary calls; it is not a stable API.

mod admin;
mod app;
mod console;
mod error;
mod host;
pub mod management;
mod platform;
mod plugins;
mod server;
pub mod version;

pub use console::cleanup as restore_terminal;
pub use error::AppError;
pub use host::lifecycle;
pub use management::diagnostics::doctor::run_offline as run_doctor;
pub use management::diagnostics::report::DoctorReport;

/// Result alias carrying [`AppError`].
pub type Result<T, E = AppError> = std::result::Result<T, E>;

#[cfg(test)]
#[path = "tests/unit/support.rs"]
mod test_support;
