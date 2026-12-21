//! # TLS Module
pub mod acme;
mod cache;
pub mod self_signed;

use std::{path::Path, sync::Arc};

use rustls::{
    ServerConfig,
    pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject as _},
};
use tokio_rustls::TlsAcceptor;

use crate::Result;
use crate::{
    config::{ManualCertConfig, TlsConfig},
    error::AppError,
    runtime::{shutdown::ServiceOutcome, state::CertStatus},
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

/// TLS startup result, including any background task that must be monitored
/// during shutdown.
pub struct TlsSetup {
    pub acceptor: Acceptor,
    pub acme_task: Option<tokio::task::JoinHandle<()>>,
    pub acme_guard: Option<acme::AcmeInitGuard>,
}

/// Construct an [`Acceptor`] from the provided [`TlsConfig`], or return
/// `None` if TLS is disabled.
///
/// Resolution order:
///   1. `tls.enabled = false`  →  `None`  (HTTP-only)
///   2. `[tls.manual_cert]`    →  load PEM files from disk
///   3. `[tls.acme]`           →  Let's Encrypt via `rustls-acme`
///   4. fallback               →  auto-generate a self-signed cert via `rcgen`
///
/// # Errors
///
/// Returns [`AppError::Tls`] if:
/// - A manual certificate path cannot be read or parsed.
/// - The ACME config is invalid (empty domain list, IP address as domain, etc.).
/// - The ACME cache directory cannot be created.
/// - The self-signed certificate cannot be generated or written to disk.
pub async fn build_acceptor(cfg: &TlsConfig, data_dir: &Path) -> Result<Option<TlsSetup>> {
    let Some(tls) = prepare(cfg, data_dir).await? else {
        return Ok(None);
    };
    let (acme_task, acme_guard) = if let Some((events, guard)) = tls.acme {
        let runtime = tokio::runtime::Handle::try_current().map_err(|_missing_runtime| {
            AppError::Tls("build_acceptor requires an active Tokio runtime in ACME mode".into())
        })?;
        let task = runtime.spawn(async move {
            if let ServiceOutcome::Failed(message) = events.run(None).await {
                log::error!("{message}");
            }
        });
        (Some(task), Some(guard))
    } else {
        (None, None)
    };
    Ok(Some(TlsSetup {
        acceptor: tls.acceptor,
        acme_task,
        acme_guard,
    }))
}

pub(crate) struct PreparedTls {
    pub(crate) acceptor: Acceptor,
    pub(crate) cert_status: CertStatus,
    pub(crate) acme: Option<(acme::AcmeEvents, acme::AcmeInitGuard)>,
}

pub(crate) async fn prepare(cfg: &TlsConfig, data_dir: &Path) -> Result<Option<PreparedTls>> {
    if !cfg.enabled {
        return Ok(None);
    }

    if let Some(manual) = &cfg.manual_cert {
        log::info!("TLS: loading manual certificate");
        return Ok(Some(PreparedTls {
            acceptor: Acceptor::Static(load_manual_cert(manual, data_dir)?),
            cert_status: CertStatus::Manual,
            acme: None,
        }));
    }

    if cfg.acme.enabled {
        log::info!(
            "TLS: starting ACME / Let's Encrypt provisioning (cache: {})",
            cfg.acme.cache_dir
        );
        let acme = acme::prepare(&cfg.acme, data_dir)?;
        return Ok(Some(PreparedTls {
            acceptor: Acceptor::Acme(acme.acceptor, acme.server_config),
            cert_status: CertStatus::Acme {
                domain: cfg.acme.domains.first().cloned().unwrap_or_default(),
            },
            acme: Some((acme.events, acme.guard)),
        }));
    }

    log::info!("TLS: no cert configured — generating/loading self-signed dev certificate");
    let acceptor = self_signed::generate_or_load(data_dir).await?;
    log::warn!(
        "TLS: using self-signed localhost dev cert (INSECURE FOR PROD — configure manual_cert or acme)"
    );
    Ok(Some(PreparedTls {
        acceptor: Acceptor::Static(acceptor),
        cert_status: CertStatus::SelfSigned,
        acme: None,
    }))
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
pub(super) fn load_pem_as_acceptor(cert_path: &Path, key_path: &Path) -> Result<Arc<TlsAcceptor>> {
    let cert_pem = crate::persistence::read_bounded(cert_path, 1024 * 1024)?;
    let key_pem = crate::persistence::read_bounded(key_path, 1024 * 1024)?;
    pem_as_acceptor(&cert_pem, &key_pem)
}

pub(super) fn pem_as_acceptor(cert_pem: &[u8], key_pem: &[u8]) -> Result<Arc<TlsAcceptor>> {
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
