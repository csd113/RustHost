//! Where the administration page may listen, and which addresses are its own.
//!
//! Loopback needs nothing. An address in a private network needs a certificate
//! and a sign-in that is not the factory one. Everything else is refused.

use std::net::{IpAddr, SocketAddr};

use hyper::{HeaderMap, header, http::uri::Authority};

use crate::config::Config;

/// Where to listen, and the names by which a browser reaches it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entrance {
    pub address: SocketAddr,
    /// Other computers can connect.
    pub is_remote: bool,
    /// Hosts with their port, in lower case.
    hosts: Vec<String>,
}

/// Networks that the internet does not route to, those of common VPNs included.
fn is_private(address: IpAddr) -> bool {
    match address {
        IpAddr::V4(address) => {
            let [first, second, _, _] = address.octets();
            // 100.64.0.0/10 is shared address space, which some VPNs use.
            let is_shared = first == 100 && (64..128).contains(&second);
            address.is_private() || address.is_link_local() || is_shared
        }
        IpAddr::V6(address) => address.is_unique_local() || address.is_unicast_link_local(),
    }
}

/// `host` as a browser sends it for a page at `scheme`.
fn normal(host: &str, port: u16, scheme: &str) -> Option<String> {
    let authority: Authority = host.parse().ok()?;
    if authority.as_str().contains('@') {
        return None;
    }
    let port = authority.port_u16().unwrap_or(port);
    let name = authority.host().trim_end_matches('.').to_ascii_lowercase();
    let is_default = matches!((scheme, port), ("http", 80) | ("https", 443));
    Some(if is_default {
        name
    } else {
        format!("{name}:{port}")
    })
}

impl Entrance {
    /// What the settings ask for.
    ///
    /// # Errors
    /// Says why the page must not listen there, and what to do instead.
    pub fn new(config: &Config) -> Result<Self, String> {
        let admin = &config.admin;
        let address = admin.bind.to_canonical();
        let is_remote = !address.is_loopback();
        if is_remote && !is_private(address) {
            return Err(format!(
                "[admin] bind = \"{address}\" is refused: use 127.0.0.1 with an SSH tunnel or a \
                 VPN, or one address of this computer in your private network"
            ));
        }
        if is_remote && (!config.tls.enabled || config.tls.manual_cert.is_none()) {
            return Err(format!(
                "[admin] bind = \"{address}\" needs HTTPS: set [tls] enabled = true and \
                 [tls.manual_cert], or use 127.0.0.1 with an SSH tunnel or a VPN"
            ));
        }
        let mut entrance = Self {
            address: SocketAddr::new(address, admin.port.get()),
            is_remote,
            hosts: Vec::new(),
        };
        let mut names = vec![match address {
            IpAddr::V4(address) => address.to_string(),
            IpAddr::V6(address) => format!("[{address}]"),
        }];
        if !is_remote {
            names.extend(["localhost", "127.0.0.1", "[::1]"].map(str::to_owned));
        }
        names.extend(admin.hosts.iter().cloned());
        entrance.hosts = names
            .iter()
            .filter_map(|name| normal(name, admin.port.get(), entrance.scheme()))
            .collect();
        Ok(entrance)
    }

    /// Other computers never get plain HTTP.
    pub const fn scheme(&self) -> &'static str {
        if self.is_remote { "https" } else { "http" }
    }

    /// Whether the request names this page and nothing else. Another name could
    /// belong to a website that points to this computer. Forwarded names do not
    /// count.
    pub fn accepts_host(&self, headers: &HeaderMap) -> bool {
        let mut hosts = headers.get_all(header::HOST).iter();
        let (Some(host), None) = (hosts.next(), hosts.next()) else {
            return false;
        };
        let default = if self.is_remote { 443 } else { 80 };
        host.to_str()
            .ok()
            .and_then(|host| normal(host, default, self.scheme()))
            .is_some_and(|host| self.hosts.contains(&host))
    }

    /// Whether the request was sent by this page, scheme and port included.
    pub fn accepts_origin(&self, headers: &HeaderMap) -> bool {
        let mut origins = headers.get_all(header::ORIGIN).iter();
        let (Some(origin), None) = (origins.next(), origins.next()) else {
            return false;
        };
        origin
            .to_str()
            .ok()
            .and_then(|origin| origin.strip_prefix(self.scheme())?.strip_prefix("://"))
            .is_some_and(|host| self.hosts.iter().any(|own| own == host))
    }
}

/// Whether a request that arrived from `peer` was made on this computer.
pub const fn is_local(peer: IpAddr) -> bool {
    peer.to_canonical().is_loopback()
}

#[cfg(test)]
#[path = "../../tests/unit/admin/policy.rs"]
mod tests;
