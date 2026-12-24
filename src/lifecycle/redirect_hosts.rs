//! Host names the HTTP redirect may send a visitor to.

use std::{
    collections::BTreeSet,
    net::{Ipv4Addr, Ipv6Addr},
};

use crate::config::Config;

/// Loopback names plus every configured public name.
///
/// The redirect copies the request's `Host` into its `Location`, so anything
/// outside this list is refused rather than reflected.
pub(super) fn allowed(config: &Config) -> Vec<String> {
    let mut hosts = BTreeSet::from([
        "127.0.0.1".to_owned(),
        "[::1]".to_owned(),
        "localhost".to_owned(),
    ]);
    for host in &config.tls.acme.domains {
        if let Some(normalized) = normalize(host) {
            hosts.insert(normalized);
        } else {
            log::warn!("Ignoring invalid redirect host candidate from [tls.acme].domains: {host}");
        }
    }
    hosts.into_iter().collect()
}

fn normalize(raw: &str) -> Option<String> {
    let host = raw.trim().trim_end_matches('.');
    if let Ok(ip) = host.parse::<Ipv4Addr>() {
        return Some(ip.to_string());
    }
    if let Ok(ip) = host.parse::<Ipv6Addr>() {
        return Some(format!("[{ip}]"));
    }
    (!host.is_empty()
        && host
            .chars()
            .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '.' | '-')))
    .then(|| host.to_ascii_lowercase())
}
