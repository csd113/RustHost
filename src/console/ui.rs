//! Shared terminal formatting.

use std::fmt::Write as _;

use crate::management::diagnostics::report::CheckStatus;

pub const RULE: &str = "──────────────────────────────────────────────────────────";

pub fn green(s: &str) -> String {
    format!("\x1b[32m{s}\x1b[0m")
}

pub fn yellow(s: &str) -> String {
    format!("\x1b[33m{s}\x1b[0m")
}

pub fn red(s: &str) -> String {
    format!("\x1b[31m{s}\x1b[0m")
}

pub fn dim(s: &str) -> String {
    format!("\x1b[2m{s}\x1b[0m")
}

pub fn bold(s: &str) -> String {
    format!("\x1b[1m{s}\x1b[0m")
}

/// A colored check result padded to one column width. Padding is applied
/// before the color so escape codes do not count as visible characters.
pub fn check_status(status: CheckStatus) -> String {
    let label = format!("{:<7}", status.label());
    match status {
        CheckStatus::Pass => green(&label),
        CheckStatus::Warn => yellow(&label),
        CheckStatus::Fail => red(&label),
        CheckStatus::NotRun => dim(&label),
    }
}

pub const fn enabled_label(enabled: bool) -> &'static str {
    if enabled { "enabled" } else { "disabled" }
}

pub fn push_header(out: &mut String, title: &str) {
    let _ = writeln!(out, "{RULE}\r");
    let _ = writeln!(out, " {}\r", bold(title));
    let _ = writeln!(out, "{RULE}\r");
}

pub fn push_controls_footer(out: &mut String, controls: &str) {
    let _ = writeln!(out, "{RULE}\r");
    out.push_str(controls);
    out.push_str("\r\n");
    let _ = writeln!(out, "{RULE}\r");
}
