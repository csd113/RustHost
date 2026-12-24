//! Read-only checks and reports about the configuration and the running server.
//!
//! Collectors here may block on the filesystem or a local socket, so the
//! console runs them in the background and draws the result.

pub mod doctor;
pub mod network;
pub mod report;
pub mod site;
pub mod summary;
