//! Facts read from a certificate that was already accepted by the TLS library.

use std::{net::IpAddr, time::SystemTime};

use rustls::pki_types::{CertificateDer, pem::PemObject as _};
use x509_cert::{
    Certificate,
    der::Decode as _,
    ext::pkix::{SubjectAltName, name::GeneralName},
};

fn first(pem: &[u8]) -> Option<Certificate> {
    let der = CertificateDer::from_pem_slice(pem).ok()?;
    Certificate::from_der(&der).ok()
}

/// When the certificate stops being valid, or `None` if it cannot be read.
pub(super) fn expires(pem: &[u8]) -> Option<SystemTime> {
    let certificate = first(pem)?;
    let validity = certificate.tbs_certificate().validity();
    Some(validity.not_after.to_system_time())
}

/// Whole days until expiry, or `None` if it has expired or cannot be read.
pub(super) fn remaining_days(pem: &[u8]) -> Option<u64> {
    let remaining = expires(pem)?.duration_since(SystemTime::now()).ok()?;
    Some(remaining.as_secs() / 86_400)
}

/// Lowercase DNS names (possibly `*.example.com`) and addresses the
/// certificate covers. Unreadable names are left out.
pub(super) fn names(pem: &[u8]) -> Vec<String> {
    let alternatives = first(pem).and_then(|certificate| {
        certificate
            .tbs_certificate()
            .get_extension::<SubjectAltName>()
            .ok()
            .flatten()
    });
    let Some((_critical, SubjectAltName(names))) = alternatives else {
        return Vec::new();
    };
    names.iter().filter_map(readable).collect()
}

fn readable(name: &GeneralName) -> Option<String> {
    match name {
        GeneralName::DnsName(name) => Some(name.as_str().to_ascii_lowercase()),
        GeneralName::IpAddress(octets) => {
            let octets = octets.as_bytes();
            <[u8; 4]>::try_from(octets)
                .map(IpAddr::from)
                .or_else(|_not_v4| <[u8; 16]>::try_from(octets).map(IpAddr::from))
                .ok()
                .map(|address| address.to_string())
        }
        _ => None,
    }
}
