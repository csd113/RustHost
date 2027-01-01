//! Plain descriptions of plugins for every kind of interface.

use std::{collections::BTreeSet, path::PathBuf};

use rusthost_package::{
    Version,
    id::{OperationId, PackageId},
    manifest::{HostCapability, HostRequest, Lifecycle, Operation, OperationKind},
    signature::PublisherKey,
};
use rusthost_plugin::protocol::{ServiceState, Status};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use super::{
    failure::CallError,
    installation::{
        install::Consent,
        sources::{SourceId, Sources},
    },
    plugin::{CallCounts, PluginState},
};

/// IDs with this prefix look official.
const OFFICIAL_PREFIX: &str = "rusthost-";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OperationView {
    pub id: OperationId,
    pub kind: OperationKind,
    pub summary: String,
    /// The sentence the operator approves.
    pub permission: String,
    /// Not approved for the installed version.
    pub new: bool,
    pub inputs: Vec<String>,
    pub outputs: Vec<String>,
}

impl OperationView {
    pub fn new(operation: &Operation, approved: &BTreeSet<OperationId>) -> Self {
        let slots = |list: &[rusthost_package::manifest::Slot]| {
            list.iter()
                .map(|slot| {
                    format!(
                        "{} ({}–{}, {})",
                        slot.name,
                        slot.min,
                        slot.max,
                        slot.media.join(", ")
                    )
                })
                .collect()
        };
        Self {
            inputs: slots(&operation.inputs),
            outputs: slots(&operation.outputs),
            id: operation.id.clone(),
            kind: operation.kind,
            summary: operation.summary.clone(),
            permission: operation.permission.clone(),
            new: !approved.contains(&operation.id),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DependencyView {
    pub id: PackageId,
    /// The plugin that needs it.
    pub by: PackageId,
    pub publisher: Option<PublisherKey>,
    pub requirement: String,
    pub required: bool,
    pub reason: String,
    /// Such as `installed 1.2.0`, `will be installed` or `not available`.
    pub state: String,
    pub version: Option<Version>,
    pub source: Option<String>,
    pub size: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Change {
    Install,
    Update {
        from: Version,
    },
    /// An older version than the one that is installed, or that was installed and
    /// left its settings or state. It needs a consent of its own.
    Downgrade {
        from: Version,
    },
    Reinstall,
}

/// A plugin that uses the one being replaced.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AffectedPlugin {
    pub id: PackageId,
    pub requirement: String,
    pub required: bool,
    pub enabled: bool,
    /// The proposed version has what it asks for.
    pub fits: bool,
}

/// What a confirmation is about, for one package.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlanItem {
    pub id: PackageId,
    pub name: String,
    pub version: Version,
    pub description: String,
    pub change: Change,
    pub publisher: Option<PublisherKey>,
    /// Requires explicit consent even with general installation approval.
    pub unverified: bool,
    /// Who made it, in words.
    pub trust: String,
    pub source: String,
    pub target: String,
    /// Size on disk.
    pub size: u64,
    pub lifecycle: Lifecycle,
    pub operations: Vec<OperationView>,
    pub host: Vec<HostRequest>,
    /// Optional services not granted to the installed version.
    pub withheld: Vec<HostCapability>,
    /// Operations of other plugins it may call.
    pub calls: Vec<OperationId>,
    pub notes: Option<String>,
    /// Anything the operator should read before confirming.
    pub warnings: Vec<String>,
    /// Settings that this version rejects. They stop the update.
    pub rejected_settings: Vec<String>,
    /// Settings or state exist that another publisher's plugin of this name may
    /// have left. An unsigned package only has a claim to its own.
    pub foreign_data: bool,
    /// Other plugins with approved calls to this plugin during a replacement.
    pub affected: Vec<AffectedPlugin>,
}

impl PlanItem {
    /// What the operator has to accept for this package in particular.
    #[must_use]
    pub fn consents(&self) -> BTreeSet<Consent> {
        [
            (self.unverified, Consent::Unverified),
            (self.foreign_data, Consent::ReuseData),
            (self.is_downgrade(), Consent::Downgrade),
        ]
        .into_iter()
        .filter_map(|(is_needed, consent)| is_needed.then_some(consent))
        .collect()
    }

    #[must_use]
    pub const fn is_downgrade(&self) -> bool {
        matches!(self.change, Change::Downgrade { from: _ })
    }
}

/// A checked and unpacked installation that waits for confirmation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Plan {
    pub id: String,
    /// In the order of activation.
    pub items: Vec<PlanItem>,
    pub dependencies: Vec<DependencyView>,
}

impl Plan {
    pub fn withheld(&self) -> impl Iterator<Item = HostCapability> + '_ {
        self.items
            .iter()
            .flat_map(|item| item.withheld.iter().copied())
    }

    #[must_use]
    pub fn consents(&self) -> BTreeSet<Consent> {
        self.items.iter().flat_map(PlanItem::consents).collect()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InstallResult {
    pub id: PackageId,
    pub version: Version,
    pub enabled: bool,
    /// Why it is not enabled, if it was meant to be.
    pub note: Option<String>,
    /// The package was not installed or updated.
    pub error: Option<CallError>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PluginView {
    pub id: PackageId,
    pub name: String,
    pub version: Version,
    pub enabled: bool,
    pub state: PluginState,
    /// A live process can report that its service is failing.
    pub service: Option<ServiceState>,
    pub last_restart: Option<i64>,
    pub restart_needed: bool,
    /// What is wrong, or what a persistent plugin reports.
    pub message: Option<String>,
    pub trust: String,
    pub publisher: Option<PublisherKey>,
    pub source: String,
    pub monitored: bool,
    /// A newer version in a catalogue that was downloaded before.
    pub update: Option<Version>,
    pub update_source: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PluginDetails {
    pub component_interface: Option<String>,
    pub plugin: PluginView,
    pub target: String,
    pub withheld: Vec<HostCapability>,
    pub description: String,
    pub license: String,
    pub homepage: Option<String>,
    pub issues: Option<String>,
    pub lifecycle: Lifecycle,
    pub operations: Vec<OperationView>,
    pub host: Vec<HostCapability>,
    pub dependencies: Vec<DependencyView>,
    pub dependents: Vec<Dependent>,
    pub status: Option<Status>,
    pub restarts: usize,
    pub last_failure: Option<String>,
    pub counts: CallCounts,
    pub size: u64,
}

/// An application or plugin that depends on another plugin.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Dependent {
    pub id: PackageId,
    pub application: bool,
    /// First dependency on an indirect path, absent for a direct user.
    pub via: Option<PackageId>,
    /// Operations approved on this direct link, or on the first hop via `via`.
    pub operations: BTreeSet<OperationId>,
    pub required: bool,
    pub enabled: bool,
}

impl Dependent {
    #[must_use]
    pub fn label(&self) -> String {
        let kind = if self.application { "Application " } else { "" };
        let via = self
            .via
            .as_ref()
            .map_or_else(String::new, |id| format!(" via {id}"));
        format!("{kind}{}{via}", self.id)
    }
}

/// A package somebody put into the plugins folder.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FoundPackage {
    pub path: PathBuf,
    /// ID and version, or why it cannot be installed.
    pub package: Result<(PackageId, Version), String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Overview {
    pub plugins: Vec<PluginView>,
    pub catalogue_revision: u64,
    pub found: Vec<FoundPackage>,
    /// Removed plugins whose settings, secrets or state are still there.
    pub kept: Vec<PackageId>,
}

/// A plugin in a downloaded catalogue.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AvailablePlugin {
    pub id: PackageId,
    pub name: String,
    pub summary: String,
    pub source: String,
    pub trust: String,
    pub publisher: Option<PublisherKey>,
    /// The newest version for this computer, if there is one.
    pub version: Option<Version>,
    /// Every version for this computer, newest first.
    pub versions: Vec<Version>,
    /// What the newest one was built for.
    pub target: Option<String>,
    pub size: Option<u64>,
    pub notes: String,
    pub installed: Option<Version>,
}

/// The result of asking one source for its catalogue.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SourceCheck {
    pub source: String,
    pub error: Option<CallError>,
}

/// What a package file contains, for `package inspect`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PackageView {
    pub id: PackageId,
    pub name: String,
    pub version: Version,
    pub description: String,
    pub license: String,
    pub target: String,
    pub digest: String,
    pub size: u64,
    pub signature: String,
    pub lifecycle: Lifecycle,
    pub operations: Vec<OperationView>,
    pub host: Vec<HostRequest>,
    pub dependencies: Vec<String>,
    pub limits: Value,
    /// Why it cannot run on this computer.
    pub incompatible: Option<String>,
}

/// Who is responsible for a package, in words.
pub fn trust_label(
    id: &PackageId,
    publisher: Option<&PublisherKey>,
    source: Option<&SourceId>,
    sources: &Sources,
) -> String {
    let label = match publisher {
        Some(key) if sources.is_revoked(key) => "signed by a revoked key",
        None if source.is_some_and(SourceId::is_official) => {
            return "the RustHost project (immutable GitHub release)".to_owned();
        }
        Some(_) => "signature verified",
        None => "unverified publisher",
    };
    if id.as_str().starts_with(OFFICIAL_PREFIX) {
        format!("{label}, not from the RustHost project")
    } else {
        label.to_owned()
    }
}

/// What a package says about its signature. Nobody has checked it.
pub fn signature_text(is_signed: bool, key: Option<String>) -> String {
    match key {
        Some(key) => {
            format!("claims key ID {key}. RustHost verifies the signature before installation")
        }
        None if is_signed => {
            "signature cannot be read. RustHost will refuse installation".to_owned()
        }
        None => "none".to_owned(),
    }
}

/// Release notes are shown on terminals, so they must not control them.
pub fn plain_text(text: &str) -> String {
    text.chars()
        .filter(|c| *c == '\n' || !c.is_control())
        .take(4_000)
        .collect()
}
