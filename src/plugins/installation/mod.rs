//! Catalogue trust, compatibility, dependency resolution and recoverable package installation.

mod app_dependencies;
pub(super) mod compatibility;
pub mod fetch;
pub(super) mod found;
pub(super) mod generation;
pub(super) mod github;
pub mod install;
pub(super) mod resolve;
pub mod sources;
pub(super) mod store;
