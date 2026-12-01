//! Operating-system integration.

pub mod browser;
#[cfg(windows)]
pub mod process;
pub mod terminal;
pub mod windows_identity;
