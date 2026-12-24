//! Binary-only command-line support.

mod args;
mod cleanup;
mod help;

pub use args::{ParseOutcome, parse_args_from, relaunch_intent_for_parse_result};
pub use cleanup::safe_cleanup;
pub use help::print_help;
