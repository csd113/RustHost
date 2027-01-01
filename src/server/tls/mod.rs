//! HTTPS certificates: which one to use, and loading it.

mod certificate;
mod manual;
mod self_signed;

use std::{path::Path, sync::Arc, time::SystemTime};

use rustls::{
    ServerConfig,
    pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject as _},
};
use tokio_rustls::TlsAcceptor;

use crate::{
    Result,
    error::AppError,
    host::{
        config::{ManualCertConfig, TlsConfig},
        runtime::status::CertStatus,
    },
};

pub use manual::check as check_manual;

/// Largest certificate or key file that is read.
const MAX_PEM_BYTES: u64 = 1024 * 1024;

pub struct PreparedTls {
    pub acceptor: TlsAcceptor,
    pub cert_status: CertStatus,
    /// When the certificate stops being valid, if it could be read.
    pub expires: Option<SystemTime>,
    /// Host names and addresses the certificate is valid for.
    pub names: Vec<String>,
}

/// Where the HTTPS certificate comes from.
///
/// Startup, Doctor and the Network page all select through this one type.
#[derive(Debug, Clone, Copy)]
pub enum CertificateSource<'a> {
    Manual(&'a ManualCertConfig),
    SelfSigned,
}

impl<'a> CertificateSource<'a> {
    /// `None` when TLS is disabled.
    pub fn select(config: &'a TlsConfig) -> Option<Self> {
        config.enabled.then_some(
            config
                .manual_cert
                .as_ref()
                .map_or(Self::SelfSigned, Self::Manual),
        )
    }
}

/// Load or create the selected certificate.
///
/// # Errors
/// Fails if the certificate or key cannot be read, parsed, matched or written.
pub async fn prepare(source: CertificateSource<'_>, data_dir: &Path) -> Result<PreparedTls> {
    let data_dir = data_dir.to_path_buf();
    let manual = match source {
        CertificateSource::Manual(manual) => Some(manual.clone()),
        CertificateSource::SelfSigned => None,
    };
    tokio::task::spawn_blocking(move || {
        if let Some(manual) = manual {
            log::info!("TLS: loading manual certificate");
            return manual::load(&manual, &data_dir);
        }
        log::warn!(
            "TLS: using a self-signed localhost certificate for development; set [tls.manual_cert] for real use"
        );
        self_signed::load_or_generate(&data_dir)
    })
    .await
    .map_err(|error| AppError::Tls(format!("certificate loading task failed: {error}")))?
}

/// Parse a PEM certificate chain and its private key.
fn acceptor_from_pem(cert_pem: &[u8], key_pem: &[u8]) -> Result<TlsAcceptor> {
    let cert_chain: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(cert_pem)
        .collect::<std::result::Result<Vec<_>, _>>()
        .map_err(|e| AppError::Tls(format!("parse certificate PEM: {e}")))?;
    if cert_chain.is_empty() {
        return Err(AppError::Tls("no certificates found in PEM".into()));
    }
    let key_der = PrivateKeyDer::from_pem_slice(key_pem)
        .map_err(|e| AppError::Tls(format!("parse key PEM: {e}")))?;
    // Named here so no process-wide default has to be installed first.
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let config = ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| AppError::Tls(format!("unsupported TLS setup: {e}")))?
        .with_no_client_auth()
        .with_single_cert(cert_chain, key_der)
        .map_err(|e| AppError::Tls(format!("invalid certificate/key pair: {e}")))?;
    Ok(TlsAcceptor::from(Arc::new(config)))
}
