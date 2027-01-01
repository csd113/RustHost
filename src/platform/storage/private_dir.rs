//! Directories holding private files, readable only by the current account.

use std::path::Path;

#[cfg(windows)]
use crate::platform::os::windows_identity::current_windows_identity;

/// Make an existing directory accessible only to the current account.
#[cfg(unix)]
pub fn restrict_to_owner(directory: &Path) -> std::io::Result<()> {
    use std::os::unix::fs::PermissionsExt as _;
    super::files::check_dir(directory)?;
    std::fs::set_permissions(directory, std::fs::Permissions::from_mode(0o700))
}

/// Make an existing directory accessible only to the current account.
///
/// ACLs are set with `icacls`. The identity comes from the `USERNAME` and
/// `USERDOMAIN` environment variables and is validated before use.
#[cfg(windows)]
pub fn restrict_to_owner(directory: &Path) -> std::io::Result<()> {
    super::files::check_dir(directory)?;
    let (userdomain, username) = current_windows_identity()?;
    // One argument, no shell: names with spaces need no quoting here.
    let grant = format!("{userdomain}\\{username}:(OI)(CI)F");
    let status = crate::platform::os::process::run_bounded(
        std::process::Command::new("icacls").arg(directory).args([
            "/inheritance:r",
            "/grant:r",
            &grant,
        ]),
        std::time::Duration::from_secs(5),
    )?;
    if status.success() {
        Ok(())
    } else {
        Err(std::io::Error::other(format!(
            "icacls failed (exit {:?})",
            status.code()
        )))
    }
}
