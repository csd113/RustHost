//! How to reach a bound listener from this machine.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

/// Loopback address of the same family.
pub const fn loopback(address: IpAddr) -> IpAddr {
    match address {
        IpAddr::V4(_) => IpAddr::V4(Ipv4Addr::LOCALHOST),
        IpAddr::V6(_) => IpAddr::V6(Ipv6Addr::LOCALHOST),
    }
}

/// Replace a wildcard bind address, which cannot be connected to portably.
pub const fn reachable(address: SocketAddr) -> SocketAddr {
    if address.ip().is_unspecified() {
        SocketAddr::new(loopback(address.ip()), address.port())
    } else {
        address
    }
}

pub fn http_url(address: SocketAddr) -> String {
    format!("http://{}", reachable(address))
}

pub fn https_url(address: SocketAddr) -> String {
    let address = reachable(address);
    match (address.port(), address.ip()) {
        (443, IpAddr::V4(ip)) => format!("https://{ip}"),
        (443, IpAddr::V6(ip)) => format!("https://[{ip}]"),
        _ => format!("https://{address}"),
    }
}
