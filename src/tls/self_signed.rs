//! A generated certificate for local development.

use std::path::Path;

use super::{MAX_PEM_BYTES, PreparedTls, acceptor_from_pem, certificate};
use crate::{
    Result,
    error::AppError,
    runtime::status::CertStatus,
    storage::{
        files::{Directory, read_bounded},
        layout,
    },
};

/// Number of days before expiry at which the cert is considered stale and
/// will be regenerated on the next startup.
const REGENERATE_BEFORE_DAYS: u64 = 30;

/// Certificates are valid for this many days when freshly generated.
const CERT_VALIDITY_DAYS: u32 = 365;

/// Names embedded in the self-signed certificate.
const CERT_SANS: &[&str] = &["localhost", "127.0.0.1", "::1"];

const BUNDLE_NAME: &str = "self-signed.pem";
const BACKUP_NAME: &str = "self-signed.previous.pem";

/// Reuse the certificate in `runtime/tls/dev/`, or create one for `localhost`.
///
/// One `self-signed.pem` bundle holds certificate and key. Renewal keeps the
/// previous bundle for recovery, and a `.crt`/`.key` pair from an older version
/// is imported without changing it. Damaged state without a usable backup is an
/// error, never a silent change of identity.
pub(super) fn load_or_generate(data_dir: &Path) -> Result<PreparedTls> {
    let bundle = current_bundle(data_dir)?;
    Ok(PreparedTls {
        acceptor: acceptor_from_pem(&bundle, &bundle)?,
        cert_status: CertStatus::SelfSigned,
        names: certificate::names(&bundle),
    })
}

fn current_bundle(data_dir: &Path) -> Result<Vec<u8>> {
    let path = layout::dev_tls(data_dir);
    let dir = Directory::open(&path)?;
    let current = load_bundle(&path.join(BUNDLE_NAME));
    let existing = match current {
        Ok(Some(bundle)) => Some(bundle),
        Ok(None) => match load_bundle(&path.join(BACKUP_NAME))? {
            Some(previous) => Some(previous),
            None => load_legacy(&path)?,
        },
        Err(error) => {
            if let Some(previous) = load_bundle(&path.join(BACKUP_NAME))? {
                log::warn!(
                    "TLS: current development bundle invalid ({error}); recovering previous pair"
                );
                Some(previous)
            } else {
                return Err(AppError::Tls(format!(
                    "development TLS bundle is invalid and no valid previous pair exists: {error}"
                )));
            }
        }
    };
    if let Some(bundle) = existing {
        if certificate::remaining_days(&bundle).is_some_and(|days| days >= REGENERATE_BEFORE_DAYS) {
            // Also completes a legacy import or recovery without changing identity.
            if read_bounded(&path.join(BUNDLE_NAME), MAX_PEM_BYTES)
                .ok()
                .as_deref()
                != Some(bundle.as_slice())
            {
                dir.write(BUNDLE_NAME, &bundle)?;
            }
            return Ok(bundle);
        }
        // Sync a complete, validated previous pair before replacing the current one.
        dir.write(BACKUP_NAME, &bundle)?;
    }
    let bundle = generate_bundle()?;
    acceptor_from_pem(&bundle, &bundle)?;
    dir.write(BUNDLE_NAME, &bundle)?;
    Ok(bundle)
}

fn load_bundle(path: &Path) -> Result<Option<Vec<u8>>> {
    let bundle = match read_bounded(path, MAX_PEM_BYTES) {
        Ok(bundle) => bundle,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e.into()),
    };
    acceptor_from_pem(&bundle, &bundle)?;
    Ok(Some(bundle))
}

fn load_legacy(path: &Path) -> Result<Option<Vec<u8>>> {
    let cert = path.join("self-signed.crt");
    let key = path.join("self-signed.key");
    if !cert.try_exists()? && !key.try_exists()? {
        return Ok(None);
    }
    let mut bundle = read_bounded(&cert, MAX_PEM_BYTES)?;
    let key = read_bounded(&key, MAX_PEM_BYTES)?;
    acceptor_from_pem(&bundle, &key)?;
    bundle.push(b'\n');
    bundle.extend_from_slice(&key);
    Ok(Some(bundle))
}

fn generate_bundle() -> Result<Vec<u8>> {
    log::info!("TLS: generating self-signed certificate for {CERT_SANS:?}");
    let params = build_cert_params()?;
    let key_pair = rcgen::KeyPair::generate()
        .map_err(|e| AppError::Tls(format!("rcgen key generation failed: {e}")))?;
    let cert = params
        .self_signed(&key_pair)
        .map_err(|e| AppError::Tls(format!("rcgen self-sign failed: {e}")))?;
    Ok(format!("{}{}", cert.pem(), key_pair.serialize_pem()).into_bytes())
}

// The cast `i64::from(CERT_VALIDITY_DAYS)` is a widening u32→i64 conversion
// that cannot overflow.
fn build_cert_params() -> Result<rcgen::CertificateParams> {
    use rcgen::{
        CertificateParams, DistinguishedName, DnValue, ExtendedKeyUsagePurpose, KeyUsagePurpose,
    };
    use time::OffsetDateTime;

    let mut params = CertificateParams::default();

    // Subject
    let mut dn = DistinguishedName::new();
    dn.push(
        rcgen::DnType::CommonName,
        DnValue::Utf8String("RustHost Dev".into()),
    );
    dn.push(
        rcgen::DnType::OrganizationName,
        DnValue::Utf8String("RustHost".into()),
    );
    params.distinguished_name = dn;

    // Validity window: now → now + CERT_VALIDITY_DAYS
    // Use checked_add to satisfy clippy::arithmetic_side_effects; the duration
    // is a compile-time constant (365 days) so overflow is impossible in
    // practice, but checked_add makes that explicit.
    let now = OffsetDateTime::now_utc();
    let expiry = now
        .checked_add(time::Duration::days(i64::from(CERT_VALIDITY_DAYS)))
        .ok_or_else(|| AppError::Tls("cert validity period overflows OffsetDateTime".into()))?;
    params.not_before = now;
    params.not_after = expiry;

    // Subject Alternative Names — required for modern browsers / TLS stacks
    for san in CERT_SANS {
        // san_for returns Result so validation errors are surfaced instead of
        // panicking during startup.
        params.subject_alt_names.push(san_for(san)?);
    }

    // Mark as end-entity (not a CA)
    params.is_ca = rcgen::IsCa::NoCa;

    // === REQUIRED FOR MODERN CLIENTS ===
    params.key_usages = vec![
        KeyUsagePurpose::DigitalSignature,
        KeyUsagePurpose::KeyEncipherment,
    ];
    params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];

    Ok(params)
}

/// Decide the correct [`rcgen::SanType`] for a raw string. IPv4/6 literals become
/// `IpAddress`, everything else becomes `DnsName`.
///
/// # Errors
///
/// Returns [`AppError::Tls`] if `s` is not a valid IP address and rcgen
/// rejects it as a [`rcgen::SanType::DnsName`].
//
// san_for is called in the production cert-generation path; a panic here
// would crash the process at startup. Errors are now surfaced as AppError::Tls.
fn san_for(s: &str) -> Result<rcgen::SanType> {
    if let Ok(ip) = s.parse::<std::net::IpAddr>() {
        Ok(rcgen::SanType::IpAddress(ip))
    } else {
        // rcgen's DnsName does not enforce all RFC 1123 constraints, so we
        // validate explicitly before delegating to it.
        if s.is_empty() {
            return Err(AppError::Tls(format!(
                "invalid SAN DNS name {s:?}: name must not be empty"
            )));
        }
        if s.split('.').any(|label| label.len() > 63) {
            return Err(AppError::Tls(format!(
                "invalid SAN DNS name {s:?}: label exceeds 63-character RFC 1123 limit"
            )));
        }
        // rcgen::DnsName implements TryFrom<&str> directly — no allocation needed.
        let dns = s
            .try_into()
            .map_err(|e| AppError::Tls(format!("invalid SAN DNS name {s:?}: {e}")))?;
        Ok(rcgen::SanType::DnsName(dns))
    }
}
