//! Facts and primitives shared by the running services.
//!
//! This layer starts nothing. [`crate::host::lifecycle`] owns the services, services
//! publish here, and diagnostics and the console read what they published.

pub mod address;
pub mod metrics;
#[deny(clippy::let_underscore_must_use)]
pub mod shutdown;
pub mod single_flight;
pub mod status;
pub mod transfer;
