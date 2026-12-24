//! Directories holding key material, readable only by the current account.

use std::path::PathBuf;

#[cfg(windows)]
use crate::platform::windows_identity::current_windows_identity;

/// A component of the requested path is a symlink.
#[derive(Debug, thiserror::Error)]
#[error("refusing to use a symlink in a private directory path")]
struct SymlinkRefused;

pub fn is_symlink_refusal(error: &std::io::Error) -> bool {
    error
        .get_ref()
        .is_some_and(<dyn std::error::Error + Send + Sync>::is::<SymlinkRefused>)
}

/// Create a directory intended to be private to the current user and harden
/// its permissions.
///
/// ## Security limitations
///
/// - Symlinks at the target path are rejected and the path is re-verified
///   after creation.
/// - A local attacker who can race filesystem operations may still exploit
///   TOCTOU windows. On hostile multi-user systems this is a real risk for
///   Tor private key material.
///
/// ## Platform notes
///
/// - **Unix**: the final directory is created with mode `0700` atomically.
/// - **Windows**: ACLs are set via `icacls`. The identity is read from the
///   `USERNAME` / `USERDOMAIN` process-environment variables (set
///   unconditionally by the Windows kernel) rather than spawning `whoami`,
///   avoiding PATH-dependency and subprocess stdout encoding issues.
///   Both values are validated before use to prevent injection into the
///   `icacls` argument string.
///
/// **Future work (Windows)**: replace the `icacls` subprocess with a direct
/// call to `SetNamedSecurityInfoW` via the `windows-sys` crate. That
/// eliminates the subprocess entirely and removes all injection surface.
pub async fn ensure_private_dir(path: PathBuf) -> std::io::Result<PathBuf> {
    let path = tokio::task::spawn_blocking(move || ensure_directory_chain(path)).await??;
    // Recheck the leaf without yielding before chmod or launching icacls.
    let ft = std::fs::symlink_metadata(&path)?.file_type();
    if ft.is_symlink() || !ft.is_dir() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            format!(
                "private dir path is not a real directory after creation: {}",
                path.display()
            ),
        ));
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700))?;
    }

    #[cfg(windows)]
    harden_windows_permissions(&path).await?;

    Ok(path)
}

fn ensure_directory_chain(path: PathBuf) -> std::io::Result<PathBuf> {
    let mut current = PathBuf::new();
    for component in path.components() {
        current.push(component.as_os_str());
        if current.as_os_str().is_empty() {
            continue;
        }
        ensure_real_directory(&current)?;
    }
    Ok(path)
}

fn ensure_real_directory(path: &std::path::Path) -> std::io::Result<()> {
    match std::fs::symlink_metadata(path) {
        Ok(meta) => {
            let file_type = meta.file_type();
            if file_type.is_symlink() {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    SymlinkRefused,
                ));
            }
            if !file_type.is_dir() {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::AlreadyExists,
                    format!("path exists but is not a directory: {}", path.display()),
                ));
            }
            Ok(())
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => create_single_directory(path),
        Err(err) => Err(err),
    }
}

#[cfg(unix)]
fn create_single_directory(path: &std::path::Path) -> std::io::Result<()> {
    use std::fs::DirBuilder;
    use std::os::unix::fs::DirBuilderExt as _;

    match DirBuilder::new().mode(0o700).create(path) {
        Ok(()) => Ok(()),
        Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => ensure_real_directory(path),
        Err(err) => Err(err),
    }
}

#[cfg(not(unix))]
fn create_single_directory(path: &std::path::Path) -> std::io::Result<()> {
    match std::fs::create_dir(path) {
        Ok(()) => Ok(()),
        Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => ensure_real_directory(path),
        Err(err) => Err(err),
    }
}

#[cfg(windows)]
async fn harden_windows_permissions(path: &std::path::Path) -> std::io::Result<()> {
    use std::{process::Stdio, time::Duration};

    let (userdomain, username) = current_windows_identity(&[])?;
    let grant_arg = format!("{userdomain}\\{username}:(OI)(CI)F");

    // Let the runtime serve local requests while Windows applies the ACL.
    // Cancellation at the service deadline must also terminate the helper.
    let mut child = tokio::process::Command::new("icacls")
        .arg(path)
        .args(["/inheritance:r", "/grant:r", &grant_arg])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .kill_on_drop(true)
        .spawn()?;
    let Ok(status) = tokio::time::timeout(Duration::from_secs(5), child.wait()).await else {
        let _ = child.kill().await;
        return Err(std::io::Error::new(
            std::io::ErrorKind::TimedOut,
            "icacls timed out",
        ));
    };
    let status = status?;
    if !status.success() {
        return Err(std::io::Error::other(format!(
            "icacls failed (exit {:?})",
            status.code()
        )));
    }

    Ok(())
}
