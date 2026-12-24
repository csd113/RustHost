//! Operating-system integration.

pub mod browser;
pub mod local_time;
#[cfg(windows)]
pub mod process;
pub mod terminal;
pub mod windows_identity;
