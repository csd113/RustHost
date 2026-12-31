//! Installed plugins: packages, processes, calls and their management.
//!
//! | Module | Responsibility |
//! | --- | --- |
//! | [`store`] | Files of each plugin |
//! | [`sources`], [`fetch`] | Catalogues, publisher keys and downloads |
//! | [`resolve`], [`install`] | What to install, and activating it safely |
//! | [`found`] | Showing the packages that wait in the plugins folder |
//! | [`generation`], [`process`], [`service`], [`plugin`] | Verified launches and running processes |
//! | [`calls`], [`scheduler`], [`tree`], [`job_files`] | Checking and running calls |
//! | [`engine`] | All of the above for one data directory |
//! | [`manage`], [`views`] | What an operator can do and see |
//! | [`tor`], [`backup`] | Operator hosting and backup coordination |

pub mod app_calls;
mod app_dependencies;
pub mod backup;
pub mod calls;
pub mod endpoint;
pub mod engine;
pub mod failure;
pub mod fetch;
mod found;
mod generation;
mod github;
pub mod grant;
pub mod install;
pub mod job_files;
pub mod jobs;
pub mod manage;
pub mod monitor;
mod platform;
pub mod plugin;
pub mod process;
mod resolve;
mod restarts;
pub mod scheduler;
mod service;
pub mod sources;
mod store;
pub mod tor;
mod tree;
pub mod views;

pub use calls::CallAnswer;
pub use process::ProgressSink;
pub use store::remove_dir;
