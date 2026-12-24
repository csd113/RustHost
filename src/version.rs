//! Version and build details.

const UNKNOWN: &str = "unknown";

#[must_use]
pub const fn package_version() -> &'static str {
    env!("CARGO_PKG_VERSION")
}

#[must_use]
pub fn product_version_line() -> String {
    format!("RustHost {}", package_version())
}

/// Output of `--version`. Release builds set the variables; others say so.
#[must_use]
pub fn cli_version_output() -> String {
    format!(
        "{}\nBuild: {}\nCommit: {}\nTarget: {}",
        product_version_line(),
        option_env!("RUSTHOST_BUILD_PROFILE").unwrap_or(UNKNOWN),
        option_env!("RUSTHOST_GIT_COMMIT").unwrap_or(UNKNOWN),
        option_env!("RUSTHOST_BUILD_TARGET").unwrap_or(UNKNOWN),
    )
}
