//! Tor hosting, which the project's Arti plugin provides.
//!
//! Arti is found in a catalogue, installed and run like any other plugin.
//! What it reports is read here
//! into one description for every interface, and is never checked by `RustHost`.

use std::path::{Path, PathBuf};

use rusthost_package::{Version, id::PackageId};
use rusthost_plugin::protocol::{ServiceState, Status};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::platform::storage::layout;
use crate::plugins::{
    failure::{Result, failed},
    installation::{
        install::{PrepareRequest, Wanted},
        sources::OFFICIAL,
    },
    plugin::PluginState,
    views::PluginView,
};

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

/// Arti keeps its directory cache apart from its identity and other state.
/// The cache can remain on disk when Tor is off or the package is removed.
pub fn cache_dir(data_dir: &Path) -> PathBuf {
    layout::plugins(data_dir).join(PLUGIN).join("state/cache")
}

/// Only the official source can supply the recommendation. A custom source
/// or file is a separate, explicit choice in the generic plugin manager.
///
/// # Errors
/// Fails only if this build names the plugin wrongly.
pub fn install_request() -> Result<PrepareRequest> {
    Ok(PrepareRequest {
        wanted: vec![Wanted::Plugin {
            id: plugin_id()?,
            version: None,
            source: Some(OFFICIAL.to_owned()),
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
        // Generic service health is authoritative. Optional details are for
        // display only. Their names remain an open decision (specification P1).
        let data = status
            .filter(|status| status.state != ServiceState::Failed)
            .and_then(|status| status.data.as_ref());
        Self {
            state: state(plugin.state, status),
            version: Some(plugin.version),
            enabled: plugin.enabled,
            percent: percent(data).map(u64::from),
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

fn percent(data: Option<&Value>) -> Option<u8> {
    let number = data?.get("bootstrap_percent")?.as_u64()?;
    u8::try_from(number).ok().filter(|number| *number <= 100)
}

/// An activation under review is not yet the published service. Only pass
/// known phase labels and a checked percentage to the operation history.
pub(in crate::plugins) fn progress(
    id: &PackageId,
    status: &Status,
) -> Option<(&'static str, Option<u8>)> {
    if id.as_str() != PLUGIN || status.state != ServiceState::Starting {
        return None;
    }
    Some(match state(PluginState::Starting, Some(status)) {
        TorState::Bootstrapping => ("Connecting to Tor", percent(status.data.as_ref())),
        TorState::Publishing => ("Publishing the site on Tor", None),
        _ => ("Starting Tor hosting", None),
    })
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
    let basic = match status.state {
        ServiceState::Failed => return TorState::Failed,
        ServiceState::Starting => TorState::Starting,
        ServiceState::Ready | ServiceState::Degraded => TorState::Running,
    };
    // There is no generic field for these details. A report without them
    // still has a usable state and an optional human-readable message.
    let phase = status.data.as_ref().and_then(|data| data.get("phase"));
    match phase.and_then(Value::as_str) {
        Some("bootstrapping") => TorState::Bootstrapping,
        Some("publishing") => TorState::Publishing,
        Some("reconnecting") => TorState::Reconnecting,
        Some("published") if status.state == ServiceState::Ready => TorState::Published,
        _ => basic,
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
