use rusthost_plugin::protocol::{ServiceState, Status};
use serde_json::json;

use super::{TorState, TorView, plugin_id};
use crate::plugins::{failure::Result, plugin::PluginState, views::PluginView};

const NAME: &str = "abcdefghijklmnopqrstuvwxyz234567abcdefghijklmnopqrstuvwx";

fn view(state: PluginState, status: Option<&Status>) -> Result<TorView> {
    let plugin = PluginView {
        id: plugin_id()?,
        name: "Tor onion service".to_owned(),
        version: rusthost_package::Version::new(0, 1, 0),
        enabled: state != PluginState::Disabled,
        state,
        service: status.map(|status| status.state),
        last_restart: None,
        restart_needed: false,
        message: None,
        trust: String::new(),
        publisher: None,
        source: String::new(),
        monitored: false,
        update: None,
        update_source: None,
    };
    Ok(TorView::new(plugin, status))
}

fn report(state: ServiceState, phase: &str, address: &str) -> Status {
    Status {
        state,
        message: None,
        data: Some(json!({ "phase": phase, "onion_address": address, "bootstrap_percent": 40 })),
    }
}

/// Detects a site that is called published although the plugin does not say so
/// now: it still connects, it stopped, or only its last report remains.
#[test]
fn only_a_running_plugin_that_says_so_is_published() -> Result<()> {
    let address = format!("{NAME}.onion");
    let published = report(ServiceState::Ready, "published", &address);
    let shown = view(PluginState::Running, Some(&published))?;
    assert_eq!(shown.state, TorState::Published);
    assert_eq!(shown.onion_address, Some(address.clone()));

    for (state, expected) in [
        (PluginState::Disabled, TorState::Disabled),
        (PluginState::Idle, TorState::Stopped),
        (PluginState::Starting, TorState::Starting),
        (PluginState::Stopping, TorState::Stopping),
        (PluginState::BackingOff, TorState::Failed),
        (PluginState::Unhealthy, TorState::Failed),
        (PluginState::Unusable, TorState::Failed),
    ] {
        let shown = view(state, Some(&published))?;
        assert_eq!((shown.state, shown.onion_address), (expected, None));
    }
    for (state, phase, expected) in [
        (
            ServiceState::Starting,
            "bootstrapping",
            TorState::Bootstrapping,
        ),
        (
            ServiceState::Degraded,
            "reconnecting",
            TorState::Reconnecting,
        ),
        (ServiceState::Degraded, "published", TorState::Running),
        (ServiceState::Failed, "published", TorState::Failed),
        (ServiceState::Ready, "of a later version", TorState::Running),
    ] {
        let shown = view(PluginState::Running, Some(&report(state, phase, &address)))?;
        assert_eq!(shown.state, expected);
    }
    let mut generic = report(ServiceState::Ready, "published", &address);
    generic.data = None;
    assert_eq!(
        view(PluginState::Running, Some(&generic))?.state,
        TorState::Running
    );
    let failed = report(ServiceState::Failed, "published", &address);
    let failed = view(PluginState::Running, Some(&failed))?;
    assert_eq!((failed.percent, failed.onion_address), (None, None));
    assert_eq!(view(PluginState::Running, None)?.state, TorState::Starting);
    Ok(())
}

/// Detects other text that is shown as the address of the site.
#[test]
fn only_an_onion_address_is_shown_as_one() -> Result<()> {
    for address in [
        "example.com",
        "abc.onion",
        &format!("{NAME}.onion\n"),
        &format!("{}.onion", NAME.to_uppercase()),
        &format!("{NAME}.onion/path"),
    ] {
        let status = report(ServiceState::Ready, "published", address);
        let shown = view(PluginState::Running, Some(&status))?;
        assert_eq!(shown.onion_address, None, "{address}");
    }
    Ok(())
}
