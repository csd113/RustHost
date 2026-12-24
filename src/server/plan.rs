//! Which listeners a configuration asks for, and which addresses each may use.
//!
//! The running server, Doctor and the Network page all read this one plan, so
//! a reported candidate is the address startup would try. A plan is a request:
//! only [`crate::runtime::status`] knows what is bound.

use std::{
    io,
    net::{SocketAddr, TcpListener},
};

use crate::{
    AppError, Result,
    config::Config,
    runtime::{address, status::ListenerRole},
};

/// Ports tried when `[server] auto_port_fallback` is on, the first included.
const FALLBACK_PORTS: u16 = 10;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ListenerPlan {
    pub role: ListenerRole,
    pub requested: SocketAddr,
    /// Fixed ports of the other listeners. `None` disables fallback.
    fallback_avoiding: Option<Vec<u16>>,
}

impl ListenerPlan {
    /// Every listener this configuration starts, in start order.
    pub fn for_config(config: &Config) -> Vec<Self> {
        let mut roles = Vec::with_capacity(4);
        if !(config.tls.enabled && config.tls.redirect_http) {
            roles.push(ListenerRole::Http);
        }
        if config.tls.enabled {
            roles.push(ListenerRole::Https);
            if config.tls.redirect_http {
                roles.push(ListenerRole::Redirect);
            }
        }
        if config.tor.enabled {
            roles.push(ListenerRole::TorIngress);
        }
        roles
            .into_iter()
            .map(|role| Self::for_role(role, config))
            .collect()
    }

    pub fn for_role(role: ListenerRole, config: &Config) -> Self {
        let bind = config.server.bind;
        let requested = match role {
            ListenerRole::Http => SocketAddr::new(bind, config.server.port.get()),
            ListenerRole::Https => SocketAddr::new(bind, config.tls.port.get()),
            ListenerRole::Redirect => SocketAddr::new(bind, config.tls.http_port.get()),
            // The operating system picks a private port for the onion relay.
            ListenerRole::TorIngress => SocketAddr::new(address::loopback(bind), 0),
        };
        let fallback = role == ListenerRole::Http && config.server.auto_port_fallback;
        Self {
            role,
            requested,
            fallback_avoiding: fallback.then(|| {
                config
                    .tls
                    .enabled
                    .then(|| config.tls.port.get())
                    .into_iter()
                    .collect()
            }),
        }
    }

    /// Addresses in the order startup tries them.
    pub fn candidates(&self) -> impl Iterator<Item = SocketAddr> + '_ {
        let last = if self.fallback_avoiding.is_some() {
            FALLBACK_PORTS
        } else {
            1
        };
        (0..last)
            .map_while(|offset| self.requested.port().checked_add(offset))
            .filter(|&port| {
                port == self.requested.port()
                    || self
                        .fallback_avoiding
                        .as_ref()
                        .is_some_and(|fixed| !fixed.contains(&port))
            })
            .map(|port| SocketAddr::new(self.requested.ip(), port))
    }

    pub const fn has_fallback(&self) -> bool {
        self.fallback_avoiding.is_some()
    }

    /// Bind the first available candidate.
    ///
    /// # Errors
    /// Fails on the first error other than an occupied port, or when every
    /// candidate is occupied.
    pub fn bind(&self) -> Result<TcpListener> {
        let failed = |addr, source| AppError::ServerBind {
            listener: self.role.label(),
            addr,
            source,
        };
        for addr in self.candidates() {
            match TcpListener::bind(addr) {
                Ok(listener) => return Ok(listener),
                Err(error) if error.kind() == io::ErrorKind::AddrInUse => {}
                Err(error) => return Err(failed(addr, error)),
            }
        }
        let advice = if self.has_fallback() {
            "every fallback port is also in use; free one or change the port in settings.toml"
        } else if self.role == ListenerRole::Http {
            "address already in use; change [server] port or set auto_port_fallback = true"
        } else {
            "address already in use; change the port in settings.toml"
        };
        Err(failed(
            self.requested,
            io::Error::new(io::ErrorKind::AddrInUse, advice),
        ))
    }
}

#[cfg(test)]
#[path = "../../tests/unit/server/plan.rs"]
mod tests;
