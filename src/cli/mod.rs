//! Binary-only command-line support.

mod args;
mod cleanup;
mod commands;
mod help;
mod run;
mod secret;

pub use args::{ParseOutcome, parse_args_from};
pub use cleanup::leave_console;
pub use commands::Parsed;
pub use help::print_help;
pub use run::run as run_command;
