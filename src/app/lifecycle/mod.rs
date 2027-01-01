//! Application approval, package changes and recovery.
//!
//! [`activate`] checks what can run. [`install`] stages a package and
//! [`switch`] replaces the deployment or rolls it back. [`site_folder`]
//! handles the site directory during these changes.

pub mod activate;
pub mod install;
mod removal;
pub mod site_folder;
mod switch;
pub(super) mod updates;
