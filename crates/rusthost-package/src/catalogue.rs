//! `catalogue.json`: what a publisher offers.

use std::collections::BTreeSet;

use semver::Version;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::{
    FORMAT,
    container::sums::is_sha256,
    id::PackageId,
    manifest::{HostRequest, PluginDependency},
    problem::Problems,
    signature::PublisherKey,
};

pub const CATALOGUE: &str = "catalogue.json";

/// Largest catalogue that is read.
pub const MAX_CATALOGUE_BYTES: u64 = 8 * 1024 * 1024;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Publisher {
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub homepage: Option<String>,
}

/// The package file for one platform.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Artifact {
    pub target: String,
    pub url: String,
    pub size: u64,
    pub sha256: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Release {
    pub version: Version,
    pub protocol: Vec<u32>,
    #[serde(default)]
    pub notes: String,
    #[serde(default)]
    pub host: Vec<HostRequest>,
    #[serde(default)]
    pub plugins: Vec<PluginDependency>,
    pub artifacts: Vec<Artifact>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Entry {
    pub id: PackageId,
    pub name: String,
    pub summary: String,
    pub releases: Vec<Release>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Catalogue {
    pub format: i64,
    /// Goes up by one with each publication.
    pub serial: u64,
    pub generated: String,
    pub publisher: Publisher,
    pub plugins: Vec<Entry>,
}

#[derive(Deserialize)]
struct RawCatalogue {
    serial: u64,
    generated: String,
    publisher: Publisher,
    plugins: Vec<Value>,
}

#[derive(Deserialize)]
struct RawEntry {
    id: PackageId,
    name: String,
    summary: String,
    releases: Vec<Value>,
}

impl Catalogue {
    /// Verify and read a catalogue. Entries this version cannot use are
    /// skipped and described in the second value.
    ///
    /// # Errors
    /// Fails if the signature, the syntax or the format is wrong.
    pub fn verify(
        bytes: &[u8],
        signature: &str,
        key: &PublisherKey,
    ) -> Result<(Self, Problems), Problems> {
        key.verify(bytes, signature, CATALOGUE)?;
        Self::parse(bytes)
    }

    /// Read a catalogue without checking who made it.
    ///
    /// # Errors
    /// Fails if the syntax or the format is wrong.
    pub fn parse(bytes: &[u8]) -> Result<(Self, Problems), Problems> {
        let syntax = |error: serde_json::Error| {
            Problems::one("catalogue-syntax", CATALOGUE, error.to_string())
        };
        let value: Value = serde_json::from_slice(bytes).map_err(syntax)?;
        if value.get("format").and_then(Value::as_i64) != Some(FORMAT) {
            return Err(Problems::one(
                "format-unknown",
                CATALOGUE,
                format!("this RustHost knows catalogue format {FORMAT}"),
            ));
        }
        let raw: RawCatalogue = serde_json::from_value(value).map_err(syntax)?;
        let mut skipped = Problems::new();
        let mut seen = BTreeSet::new();
        let mut plugins = Vec::new();
        for (index, value) in raw.plugins.into_iter().enumerate() {
            match serde_json::from_value::<RawEntry>(value) {
                Ok(entry) if !seen.insert(entry.id.clone()) => {
                    skipped.push("catalogue-entry", entry.id.as_str(), "is listed twice");
                }
                Ok(entry) => plugins.push(read_entry(entry, &mut skipped)),
                Err(error) => {
                    let place = format!("plugins[{}]", index.saturating_add(1));
                    skipped.push("catalogue-entry", place, error.to_string());
                }
            }
        }
        let catalogue = Self {
            format: FORMAT,
            serial: raw.serial,
            generated: raw.generated,
            publisher: raw.publisher,
            plugins,
        };
        Ok((catalogue, skipped))
    }

    #[must_use]
    pub fn entry(&self, id: &PackageId) -> Option<&Entry> {
        self.plugins.iter().find(|entry| entry.id == *id)
    }
}

fn read_entry(raw: RawEntry, skipped: &mut Problems) -> Entry {
    let mut releases: Vec<Release> = Vec::new();
    for value in raw.releases {
        let release = match serde_json::from_value::<Release>(value) {
            Ok(release) => release,
            Err(error) => {
                skipped.push("catalogue-entry", raw.id.as_str(), error.to_string());
                continue;
            }
        };
        let place = format!("{} {}", raw.id, release.version);
        let mut targets = BTreeSet::new();
        let usable = !release.artifacts.is_empty()
            && release.artifacts.iter().all(|artifact| {
                !artifact.target.is_empty()
                    && targets.insert(&artifact.target)
                    && artifact.url.starts_with("https://")
                    && is_sha256(&artifact.sha256)
            });
        if !usable
            || (targets.len() > 1
                && targets
                    .iter()
                    .any(|t| t.as_str() == crate::manifest::COMPONENT_TARGET))
        {
            skipped.push(
                "catalogue-entry",
                place,
                "expected files with unique targets, an https:// address and a SHA-256",
            );
        } else if releases
            .iter()
            .any(|known| known.version == release.version)
        {
            skipped.push("catalogue-entry", place, "is listed twice");
        } else {
            releases.push(release);
        }
    }
    Entry {
        id: raw.id,
        name: raw.name,
        summary: raw.summary,
        releases,
    }
}
