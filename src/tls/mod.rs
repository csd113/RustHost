//! # TLS Module
pub mod acme;
mod cache;
mod self_signed;

use std::{path::Path, sync::Arc};

use rustls::{
    ServerConfig,
    pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject as _},
};
use tokio_rustls::TlsAcceptor;

use crate::Result;
use crate::{
    config::{AcmeConfig, ManualCertConfig, TlsConfig},
    error::AppError,
    runtime::status::CertStatus,
};

fn is_rooted_path(path: &Path) -> bool {
    use std::path::Component;

    path.components()
        .any(|component| matches!(component, Component::Prefix(_) | Component::RootDir))
}

/// A TLS acceptor that is either a static [`TlsAcceptor`] (manual cert or
/// self-signed) or an [`rustls_acme::AcmeAcceptor`] (Let's Encrypt / rustls-acme).
#[derive(Clone)]
pub enum Acceptor {
    /// Static certificate — manual PEM files or a self-signed dev cert.
    Static(Arc<TlsAcceptor>),
    /// Let's Encrypt certificate managed by `rustls-acme`.
    Acme(Arc<rustls_acme::AcmeAcceptor>, Arc<ServerConfig>),
}

pub struct PreparedTls {
    pub acceptor: Acceptor,
    pub cert_status: CertStatus,
    pub acme: Option<(acme::AcmeEvents, acme::AcmeInitGuard)>,
}

/// Where the HTTPS certificate comes from.
///
/// Startup, Doctor and the Network page all select through this one function,
/// so a manual certificate wins everywhere.
#[derive(Debug, Clone, Copy)]
pub enum CertificateSource<'a> {
    Manual(&'a ManualCertConfig),
    Acme(&'a AcmeConfig),
    SelfSigned,
}

impl<'a> CertificateSource<'a> {
    /// `None` when TLS is disabled.
    pub fn select(config: &'a TlsConfig) -> Option<Self> {
        config.enabled.then_some({
            match &config.manual_cert {
                Some(manual) => Self::Manual(manual),
                None if config.acme.enabled => Self::Acme(&config.acme),
                None => Self::SelfSigned,
            }
        })
    }
}

/// Load or create the selected certificate. No background work starts here:
/// the caller runs `acme` once the HTTPS listener is bound.
///
/// # Errors
/// Fails if the certificate or key cannot be read, parsed, matched or written.
pub async fn prepare(source: CertificateSource<'_>, data_dir: &Path) -> Result<PreparedTls> {
    match source {
        CertificateSource::Manual(manual) => {
            log::info!("TLS: loading manual certificate");
            let manual = manual.clone();
            let data_dir = data_dir.to_path_buf();
            let acceptor =
                tokio::task::spawn_blocking(move || load_manual_cert(&manual, &data_dir))
                    .await
                    .map_err(|error| {
                        AppError::Tls(format!("certificate loading task failed: {error}"))
                    })??;
            Ok(PreparedTls {
                acceptor: Acceptor::Static(acceptor),
                cert_status: CertStatus::Manual,
                acme: None,
            })
        }
        CertificateSource::Acme(config) => {
            log::info!(
                "TLS: starting ACME / Let's Encrypt provisioning (cache: {})",
                config.cache_dir
            );
            let acme = acme::prepare(config, data_dir)?;
            Ok(PreparedTls {
                acceptor: Acceptor::Acme(acme.acceptor, acme.server_config),
                cert_status: CertStatus::Acme {
                    domain: config.domains.first().cloned().unwrap_or_default(),
                },
                acme: Some((acme.events, acme.guard)),
            })
        }
        CertificateSource::SelfSigned => {
            log::info!("TLS: no certificate configured — using a self-signed development one");
            let acceptor = self_signed::generate_or_load(data_dir).await?;
            log::warn!(
                "TLS: the self-signed localhost certificate is for development only; set [tls.manual_cert] for real use"
            );
            Ok(PreparedTls {
                acceptor: Acceptor::Static(acceptor),
                cert_status: CertStatus::SelfSigned,
                acme: None,
            })
        }
    }
}

/// Read-only check that startup could use this certificate and key.
///
/// # Errors
/// Returns the same error startup would.
pub fn check_manual(config: &ManualCertConfig, data_dir: &Path) -> Result<()> {
    load_manual_cert(config, data_dir).map(drop)
}

// ---------------------------------------------------------------------------
// Manual cert loader
// ---------------------------------------------------------------------------

fn load_manual_cert(cfg: &ManualCertConfig, data_dir: &Path) -> Result<Arc<TlsAcceptor>> {
    use std::path::Component;

    // Reject ParentDir components before joining with data_dir. A pure
    // string/lexical starts_with check on the joined path can be fooled by
    // paths like "../outside.crt" — they pass the prefix test as a string but the
    // OS resolves them to a location entirely outside data_dir.
    // Mirror the pattern already used by validate_acme_config in acme.rs.
    if Path::new(&cfg.cert_path)
        .components()
        .any(|c| c == Component::ParentDir)
    {
        return Err(AppError::Tls(
            "cert_path must not contain parent directory components".into(),
        ));
    }
    if Path::new(&cfg.key_path)
        .components()
        .any(|c| c == Component::ParentDir)
    {
        return Err(AppError::Tls(
            "key_path must not contain parent directory components".into(),
        ));
    }

    // Absolute paths are also unconditionally rejected — cert files must live
    // inside the data directory, not be referenced by a rooted path.
    if is_rooted_path(Path::new(&cfg.cert_path)) {
        return Err(AppError::Tls(
            "cert_path must be a relative path (no leading '/')".into(),
        ));
    }
    if is_rooted_path(Path::new(&cfg.key_path)) {
        return Err(AppError::Tls(
            "key_path must be a relative path (no leading '/')".into(),
        ));
    }

    let cert_path = data_dir.join(&cfg.cert_path);
    let key_path = data_dir.join(&cfg.key_path);

    // Canonicalize both the data_dir anchor and the resolved paths, then
    // verify containment on the canonical forms.
    // This catches any remaining escapes via symlinks that survive the component
    // check above (e.g. a symlink inside data_dir pointing outside it).
    let canonical_data_dir = std::fs::canonicalize(data_dir)
        .map_err(|e| AppError::Tls(format!("cannot canonicalize data_dir: {e}")))?;
    let canonical_cert = std::fs::canonicalize(&cert_path)
        .map_err(|e| AppError::Tls(format!("cannot resolve cert_path '{}': {e}", cfg.cert_path)))?;
    let canonical_key = std::fs::canonicalize(&key_path)
        .map_err(|e| AppError::Tls(format!("cannot resolve key_path '{}': {e}", cfg.key_path)))?;

    if !canonical_cert.starts_with(&canonical_data_dir) {
        return Err(AppError::Tls(format!(
            "cert_path resolves outside data_dir after canonicalization: {}",
            cfg.cert_path
        )));
    }
    if !canonical_key.starts_with(&canonical_data_dir) {
        return Err(AppError::Tls(format!(
            "key_path resolves outside data_dir after canonicalization: {}",
            cfg.key_path
        )));
    }

    log::debug!(
        "TLS: loading cert from {} and key from {}",
        canonical_cert.display(),
        canonical_key.display()
    );

    // Use the canonical paths for I/O to avoid any TOCTOU between the check
    // above and the actual read in load_pem_as_acceptor.
    load_pem_as_acceptor(&canonical_cert, &canonical_key)
}

// ---------------------------------------------------------------------------
// Shared PEM → TlsAcceptor helper
// ---------------------------------------------------------------------------

/// Parse a PEM certificate chain and a PEM private key from disk and produce
/// a [`TlsAcceptor`] backed by a [`rustls::ServerConfig`].
///
/// # Errors
///
/// Returns [`AppError::Tls`] if the certificate or key file cannot be read,
/// parsed, or if the resulting pair is invalid.
pub fn load_pem_as_acceptor(cert_path: &Path, key_path: &Path) -> Result<Arc<TlsAcceptor>> {
    let cert_pem = crate::storage::files::read_bounded(cert_path, 1024 * 1024)?;
    let key_pem = crate::storage::files::read_bounded(key_path, 1024 * 1024)?;
    pem_as_acceptor(&cert_pem, &key_pem)
}

pub fn pem_as_acceptor(cert_pem: &[u8], key_pem: &[u8]) -> Result<Arc<TlsAcceptor>> {
    let cert_chain: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(cert_pem)
        .collect::<std::result::Result<Vec<_>, _>>()
        .map_err(|e| AppError::Tls(format!("parse certificate PEM: {e}")))?;
    if cert_chain.is_empty() {
        return Err(AppError::Tls("no certificates found in PEM".into()));
    }
    let key_der = PrivateKeyDer::from_pem_slice(key_pem)
        .map_err(|e| AppError::Tls(format!("parse key PEM: {e}")))?;

    // --- ServerConfig --------------------------------------------------------
    let server_cfg = ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(cert_chain, key_der)
        .map_err(|e| AppError::Tls(format!("invalid certificate/key pair: {e}")))?;

    Ok(Arc::new(TlsAcceptor::from(Arc::new(server_cfg))))
}
