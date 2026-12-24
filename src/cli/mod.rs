//! Binary-only command-line support.

mod args;
mod cleanup;
mod help;

pub use args::{ParseOutcome, parse_args_from};
pub use cleanup::safe_cleanup;
pub use help::print_help;
