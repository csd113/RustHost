//! Tor hosting, which the project's Arti plugin provides.
//!
//! This is the only place where core knows a plugin by name. It is found in a
//! catalogue, installed and run like any other. What it reports is read here
//! into one description for every interface, and is never checked by `RustHost`.

use std::path::Path;

use rusthost_package::{Version, id::PackageId};
use rusthost_plugin::protocol::{ServiceState, Status};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use super::{
    failure::{Result, failed},
    install::{PrepareRequest, Wanted},
    plugin::PluginState,
    views::PluginView,
};
use crate::storage::layout;

const PLUGIN: &str = "rusthost-arti";
/// Characters before `.onion` in the address of an onion service.
const ADDRESS_CHARS: usize = 56;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum TorState {
    NotInstalled,
    Disabled,
    /// Enabled, but `RustHost` is not running it.
    Stopped,
    Starting,
    Bootstrapping,
    Publishing,
    /// Says the plugin. It is no proof that a visitor reached the site.
    Published,
    Reconnecting,
    /// The plugin runs and reports nothing that is known here.
    Running,
    Stopping,
    Failed,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TorView {
    pub plugin: PackageId,
    pub state: TorState,
    /// The installed version, which is independent of the one of `RustHost`.
    pub version: Option<Version>,
    pub enabled: bool,
    /// How far the plugin got with connecting to Tor.
    pub percent: Option<u64>,
    /// Known before visitors can use it.
    pub onion_address: Option<String>,
    /// What is wrong, or what the plugin says.
    pub message: Option<String>,
    pub trust: Option<String>,
}

pub fn plugin_id() -> Result<PackageId> {
    PLUGIN
        .parse()
        .map_err(failed("The name of the Tor plugin is not valid"))
}

/// Whether the plugin is installed, or was and left its data.
pub fn is_known(data_dir: &Path) -> bool {
    layout::plugins(data_dir).join(PLUGIN).exists()
}

/// Look for the newest version now, and prepare to install it.
///
/// # Errors
/// Fails only if this build names the plugin wrongly.
pub fn install_request() -> Result<PrepareRequest> {
    Ok(PrepareRequest {
        wanted: vec![Wanted::Plugin {
            id: plugin_id()?,
            version: None,
            source: None,
        }],
        refresh: true,
        ..PrepareRequest::default()
    })
}

impl TorView {
    #[must_use]
    pub const fn not_installed(plugin: PackageId) -> Self {
        Self {
            plugin,
            state: TorState::NotInstalled,
            version: None,
            enabled: false,
            percent: None,
            onion_address: None,
            message: None,
            trust: None,
        }
    }

    pub fn new(plugin: PluginView, status: Option<&Status>) -> Self {
        // An earlier report says nothing about a plugin that does not run.
        let status = status.filter(|_| plugin.state == PluginState::Running);
        let data = status.and_then(|status| status.data.as_ref());
        Self {
            state: state(plugin.state, status),
            version: Some(plugin.version),
            enabled: plugin.enabled,
            percent: data
                .and_then(|data| data.get("bootstrap_percent"))
                .and_then(Value::as_u64)
                .filter(|percent| *percent <= 100),
            onion_address: data
                .and_then(|data| data.get("onion_address"))
                .and_then(Value::as_str)
                .filter(|address| is_onion_address(address))
                .map(str::to_owned),
            message: plugin.message,
            trust: Some(plugin.trust),
            plugin: plugin.id,
        }
    }
}

fn state(plugin: PluginState, status: Option<&Status>) -> TorState {
    let status = match plugin {
        PluginState::Removed => return TorState::NotInstalled,
        PluginState::Disabled => return TorState::Disabled,
        PluginState::Idle => return TorState::Stopped,
        PluginState::Stopping => return TorState::Stopping,
        PluginState::BackingOff | PluginState::Unhealthy | PluginState::Unusable => {
            return TorState::Failed;
        }
        PluginState::Starting | PluginState::Running => status,
    };
    let Some(status) = status else {
        return TorState::Starting;
    };
    let phase = status.data.as_ref().and_then(|data| data.get("phase"));
    match (status.state, phase.and_then(Value::as_str)) {
        (ServiceState::Failed, _) => TorState::Failed,
        (_, Some("bootstrapping")) => TorState::Bootstrapping,
        (_, Some("publishing")) => TorState::Publishing,
        (_, Some("reconnecting")) => TorState::Reconnecting,
        (ServiceState::Ready, Some("published")) => TorState::Published,
        (ServiceState::Starting, _) => TorState::Starting,
        (ServiceState::Ready | ServiceState::Degraded, _) => TorState::Running,
    }
}

/// Interfaces show it as an address, so nothing else may pass for one.
fn is_onion_address(text: &str) -> bool {
    text.strip_suffix(".onion").is_some_and(|name| {
        name.len() == ADDRESS_CHARS
            && name
                .bytes()
                .all(|byte| matches!(byte, b'a'..=b'z' | b'2'..=b'7'))
    })
}

#[cfg(test)]
#[path = "../../tests/unit/plugins/tor.rs"]
mod tests;
