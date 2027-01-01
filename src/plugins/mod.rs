//! Installed plugins: packages, processes, calls and their management.
//!
//! | Module | Responsibility |
//! | --- | --- |
//! | [`installation`] | Sources, publisher keys, downloads, dependencies and installed files |
//! | [`calls`] | Caller permissions, dispatch and nested calls |
//! | [`jobs`] | Scheduling, file exchange and job execution |
//! | [`supervision`], [`plugin`] | Worker processes, service lifecycles and resource use |
//! | [`engine`] | Running the installed plugins for one data directory |
//! | [`manage`], [`views`] | What an operator can do and see |
//! | [`integrations`] | Tor hosting and backup coordination |

pub mod calls;
mod component;
pub mod endpoint;
pub mod engine;
pub mod failure;
pub mod installation;
pub mod integrations;
pub mod jobs;
pub mod manage;
pub mod plugin;
pub mod supervision;
pub mod views;

pub use calls::dispatch::CallAnswer;
pub use installation::store::remove_dir;
pub use supervision::process::ProgressSink;
