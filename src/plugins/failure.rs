//! Errors of plugin operations: a stable code and a sentence for the operator.

use std::fmt::Display;

use rusthost_package::Error as PackageError;
pub use rusthost_plugin::protocol::{CallError, code};

pub type Result<T, E = CallError> = std::result::Result<T, E>;

/// Codes of management actions, next to the shared ones in [`code`].
pub const PACKAGE_INVALID: &str = "package-invalid";
pub const NOT_TRUSTED: &str = "not-trusted";
pub const DEPENDENCY: &str = "dependency";
pub const CONFLICT: &str = "conflict";
pub const SETTINGS_INVALID: &str = "settings-invalid";
pub const NOT_FOUND: &str = "not-found";
pub const SOURCE_FAILED: &str = "source-failed";

pub fn refuse(code: &str, message: impl Into<String>) -> CallError {
    CallError::new(code, message)
}

/// For an operating system error: say what was being done.
pub fn failed<E: Display>(action: &str) -> impl FnOnce(E) -> CallError {
    move |error| CallError::new(code::INTERNAL, format!("{action}: {error}"))
}

/// For a package that cannot be used.
pub fn invalid_package(error: PackageError) -> CallError {
    match error {
        PackageError::Invalid(problems) => CallError::new(PACKAGE_INVALID, problems.to_string()),
        PackageError::Io(error) => failed("The package could not be read")(error),
    }
}
