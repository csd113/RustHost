//! A certificate and key supplied by the operator. These files are only read.

use std::path::{Path, PathBuf};

use super::{MAX_PEM_BYTES, PreparedTls, acceptor_from_pem, certificate};
use crate::{
    Result,
    error::AppError,
    host::{config::ManualCertConfig, runtime::status::CertStatus},
    platform::storage::{files::read_bounded, layout::relative_path_problem},
};

/// Check that startup could use this certificate and key.
///
/// # Errors
/// Returns the same error startup would.
pub fn check(config: &ManualCertConfig, data_dir: &Path) -> Result<()> {
    load(config, data_dir).map(drop)
}

pub(super) fn load(config: &ManualCertConfig, data_dir: &Path) -> Result<PreparedTls> {
    let cert = read_bounded(
        &locate("cert_path", &config.cert_path, data_dir)?,
        MAX_PEM_BYTES,
    )?;
    let key = read_bounded(
        &locate("key_path", &config.key_path, data_dir)?,
        MAX_PEM_BYTES,
    )?;
    Ok(PreparedTls {
        acceptor: acceptor_from_pem(&cert, &key)?,
        cert_status: CertStatus::Manual,
        expires: certificate::expires(&cert),
        names: certificate::names(&cert),
    })
}

/// Resolve a configured path and keep it inside the data directory. The
/// resolved form is checked and returned, so a link cannot lead outside.
fn locate(setting: &str, configured: &str, data_dir: &Path) -> Result<PathBuf> {
    if let Some(problem) = relative_path_problem(configured) {
        return Err(AppError::Tls(format!("{setting} {problem}")));
    }
    let root = data_dir
        .canonicalize()
        .map_err(|e| AppError::Tls(format!("cannot resolve the data directory: {e}")))?;
    let path = root
        .join(configured)
        .canonicalize()
        .map_err(|e| AppError::Tls(format!("cannot resolve {setting} '{configured}': {e}")))?;
    if path.starts_with(&root) {
        Ok(path)
    } else {
        Err(AppError::Tls(format!(
            "{setting} leads outside the data directory: {configured}"
        )))
    }
}
