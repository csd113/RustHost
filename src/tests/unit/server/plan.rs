use std::net::{Ipv4Addr, TcpListener};

use super::{ListenerPlan, ListenerRole};
use crate::host::config::Config;

/// Detects a fallback that takes the HTTPS port, or a fixed port that silently
/// moves. The server and Doctor both rely on this one decision.
#[test]
fn a_busy_port_falls_back_only_when_allowed() -> Result<(), Box<dyn std::error::Error>> {
    let busy = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
    let port = busy.local_addr()?.port();
    let next = port.checked_add(1).ok_or("no port after the busy one")?;
    let mut config = Config::default();
    config.server.port = port.try_into()?;
    config.tls.enabled = true;
    config.tls.port = next.try_into()?;

    assert!(
        ListenerPlan::for_role(ListenerRole::Http, &config)
            .bind()
            .is_err()
    );

    config.server.auto_port_fallback = true;
    let bound = ListenerPlan::for_role(ListenerRole::Http, &config)
        .bind()?
        .local_addr()?
        .port();
    assert!(bound != port && bound != next, "{bound}");
    Ok(())
}
