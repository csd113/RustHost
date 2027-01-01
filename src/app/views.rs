//! What an operator sees of the application.

use std::{collections::BTreeMap, path::PathBuf};

use rusthost_package::{
    Version, id::PackageId, manifest::app::AppCapability, signature::PublisherKey,
};
use serde::{Deserialize, Serialize};

/// What the public listeners serve.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum SiteState {
    /// Nothing but the placeholder page, so an application can be installed.
    Empty,
    Static,
    /// A package is checked and waits for the operator. The site is unchanged.
    AwaitingApproval,
    /// Waits for the operator's approval. Visitors get `503`.
    Requested,
    Active,
    /// Approved, but it cannot run. Visitors get `503`.
    Unavailable,
}

impl SiteState {
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Empty => "empty",
            Self::Static => "static",
            Self::AwaitingApproval => "awaiting approval",
            Self::Requested => "requested",
            Self::Active => "active",
            Self::Unavailable => "unavailable",
        }
    }
}

/// The problem of a site whose folder is gone. The administration page looks for
/// exactly this text.
pub const MISSING_FOLDER: &str = "the site folder is missing";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppView {
    pub state: SiteState,
    pub app: Option<AppSummary>,
    /// Why it is unavailable, or why a static site has nothing to serve.
    pub problem: Option<String>,
    /// A static site has this file, which starts nothing by itself.
    pub manifest_in_site: Option<PathBuf>,
    /// Package files in the folder of a site without an application. They are
    /// never served.
    pub packages_in_site: Vec<String>,
}

impl SiteState {
    /// Whether the folder is served as it is.
    #[must_use]
    pub const fn is_static(self) -> bool {
        matches!(self, Self::Empty | Self::Static | Self::AwaitingApproval)
    }
}

/// A provider can serve the application while refusing another plugin's grant.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PluginCheck {
    pub problem: Option<String>,
    pub caller_errors: BTreeMap<PackageId, String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppSummary {
    pub update_source: Option<String>,
    pub release: Option<Box<super::lifecycle::updates::Release>>,
    pub id: PackageId,
    pub has_handler: bool,
    pub version: Version,
    pub capabilities: Vec<AppCapability>,
    pub plugins: Vec<PackageId>,
    /// Reachable providers and any grant errors. The shared plugin list
    /// supplies current service and settings health.
    pub plugin_checks: BTreeMap<PackageId, PluginCheck>,
    /// Number of the last applied migration.
    pub schema: u32,
    /// Jobs and tasks that wait or run now.
    pub jobs: usize,
    /// Digest of the package that installed it.
    pub package: Option<String>,
    pub publisher: Option<PublisherKey>,
}

/// What replaces the installed application, if there is one.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ChangeKind {
    Install,
    Update,
    Downgrade,
}

/// The package of a plan.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlannedPackage {
    pub kind: ChangeKind,
    /// The approval is for exactly this content.
    pub digest: String,
    pub size: u64,
    pub publisher: Option<PublisherKey>,
    /// What the signature proves, in a sentence.
    pub trust: String,
    /// The installed version, or the version that last used the kept data
    /// when returning to an older release after removal.
    pub from: Option<Version>,
    pub replaces_installed: bool,
    /// Permissions, plugins and features that the installed version lacks.
    pub added: Vec<String>,
    /// What stops working.
    pub removed: Vec<String>,
    /// How many migrations change the database.
    pub migrations: usize,
    /// Files in the installed code that the operator added or changed. They are
    /// set aside.
    pub edited: Vec<String>,
    pub warnings: Vec<String>,
}

/// Files of the operator that were in the replaced code.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SetAside {
    /// Below the data directory.
    pub folder: String,
    pub files: Vec<String>,
}

/// What an application that is not installed left behind.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeptData {
    pub id: PackageId,
    /// The version that used it last.
    pub version: Option<Version>,
    pub database: u64,
    /// How many files the application stored, and their size.
    pub files: usize,
    pub file_bytes: u64,
    pub has_settings: bool,
    pub has_secrets: bool,
}

/// What the operator is asked to approve.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppPlan {
    /// Names this preview when it is approved.
    pub plan: String,
    pub id: PackageId,
    pub name: String,
    pub version: Version,
    pub has_handler: bool,
    pub description: Option<String>,
    pub license: Option<String>,
    pub homepage: Option<String>,
    pub capabilities: Vec<PlannedCapability>,
    pub plugins: Vec<PlannedPlugin>,
    pub routes: Vec<PlannedRoute>,
    pub tasks: Vec<PlannedTask>,
    /// Number of the highest migration.
    pub schema: u32,
    /// Data of an earlier activation is used again.
    pub keeps_data: bool,
    /// What has to be solved before it can be approved.
    pub problems: Vec<String>,
    /// A reapproval of a verified package already in place.
    pub installed: Option<super::record::FromPackage>,
    /// A change involving a newly staged package.
    pub package: Option<PlannedPackage>,
}

impl AppPlan {
    /// Qualified optional parts initially unchecked in this review.
    pub fn declined(&self) -> impl Iterator<Item = String> {
        let capabilities = self
            .capabilities
            .iter()
            .filter(|item| item.declined && !item.required)
            .map(|item| format!("capability:{}", item.capability));
        let plugins = self
            .plugins
            .iter()
            .filter(|item| item.declined && !item.required)
            .map(|item| format!("plugin:{}", item.id));
        capabilities.chain(plugins)
    }

    /// Whether a new application lacks nothing but settings and secrets. They
    /// can be set while its package waits.
    #[must_use]
    pub fn waits_for_settings(&self) -> bool {
        let is_new = self
            .package
            .as_ref()
            .is_some_and(|package| !package.replaces_installed);
        let mut plugins = self.plugins.iter();
        is_new
            && !self.problems.is_empty()
            && !plugins.any(|need| need.required && need.problem.is_some())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlannedCapability {
    pub capability: AppCapability,
    pub required: bool,
    pub reason: String,
    /// Not granted in place, or declined on the version being replaced.
    pub declined: bool,
}

/// A compatible stable release from a verified, cached catalogue. The
/// plugin manager checks the actual operations and files after download.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PluginOffer {
    pub version: Version,
    pub source: String,
    pub stale: bool,
    pub publisher: Option<PublisherKey>,
    pub size: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlannedPlugin {
    pub id: PackageId,
    pub needs: String,
    pub required: bool,
    pub reason: String,
    /// Not granted in place, or declined on the version being replaced.
    pub declined: bool,
    pub installed: Option<Version>,
    pub enabled: bool,
    /// Publisher named by the application, if any.
    pub publisher: Option<PublisherKey>,
    pub source: Option<String>,
    pub size: Option<u64>,
    pub offers: Vec<PluginOffer>,
    /// Whose plugin is approved.
    pub trust: Option<String>,
    /// Operation and the sentence that describes it.
    pub operations: Vec<(String, Option<String>)>,
    /// Why it cannot be used now.
    pub problem: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlannedRoute {
    pub name: String,
    pub path: String,
    pub methods: Vec<String>,
    /// Other sites may send requests on behalf of a visitor.
    pub cross_origin: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlannedTask {
    pub name: String,
    /// Milliseconds between runs.
    pub every: Option<u64>,
}
