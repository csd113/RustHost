//! What an operator sees of the application.

use std::path::PathBuf;

use rusthost_package::{Version, id::PackageId, manifest::app::AppCapability};
use serde::{Deserialize, Serialize};

/// What the public listeners serve.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum SiteState {
    Static,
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
            Self::Static => "static",
            Self::Requested => "requested",
            Self::Active => "active",
            Self::Unavailable => "unavailable",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppView {
    pub state: SiteState,
    pub app: Option<AppSummary>,
    /// Why it is unavailable, or why a static site has nothing to serve.
    pub problem: Option<String>,
    /// A static site has this file, which starts nothing by itself.
    pub manifest_in_site: Option<PathBuf>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppSummary {
    pub id: PackageId,
    pub version: Version,
    pub capabilities: Vec<AppCapability>,
    pub plugins: Vec<PackageId>,
    /// Number of the last applied migration.
    pub schema: u32,
    /// Jobs and tasks that wait or run now.
    pub jobs: usize,
}

/// What the operator is asked to approve.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppPlan {
    /// Names this preview when it is approved.
    pub plan: String,
    pub id: PackageId,
    pub name: String,
    pub version: Version,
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
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlannedCapability {
    pub capability: AppCapability,
    pub required: bool,
    pub reason: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlannedPlugin {
    pub id: PackageId,
    pub needs: String,
    pub required: bool,
    pub reason: String,
    pub installed: Option<Version>,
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
