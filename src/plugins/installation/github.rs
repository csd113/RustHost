//! Official releases. Only GitHub's HTTPS API can vouch for an asset.
//! Cached catalogues aid selection but never authorize a download.

use std::collections::BTreeSet;

use rusthost_package::{
    Version,
    catalogue::{CATALOGUE, Catalogue, MAX_CATALOGUE_BYTES},
    container::sums::{is_sha256, sha256},
    id::PackageId,
};
use serde::Deserialize;

use super::{
    fetch::Fetcher,
    resolve::{Candidate, Listing},
};
use crate::plugins::failure::{CallError, NOT_TRUSTED, Result, refuse};

pub(super) const REPOSITORY: &str = "csd113/RustHost-Plugins";
const REPOSITORY_ID: u64 = 1_509_511_041;
const API_LIMIT: u64 = 1024 * 1024;

pub(super) fn latest() -> String {
    format!("https://api.github.com/repos/{REPOSITORY}/releases/latest")
}

fn invalid() -> CallError {
    refuse(
        NOT_TRUSTED,
        "expected an immutable published RustHost plugin release with matching GitHub assets and SHA-256 digests",
    )
}

#[derive(Deserialize)]
struct Repository {
    id: u64,
    full_name: String,
}

#[derive(Deserialize)]
struct Actor {
    id: u64,
    login: String,
}

impl Actor {
    fn is_actions(&self) -> bool {
        self.id == 41_898_282 && self.login == "github-actions[bot]"
    }
}

#[derive(Deserialize)]
struct Release {
    author: Actor,
    tag_name: String,
    html_url: String,
    draft: bool,
    prerelease: bool,
    immutable: bool,
    published_at: String,
    assets: Vec<Asset>,
}

#[derive(Deserialize)]
struct Asset {
    uploader: Actor,
    name: String,
    state: String,
    browser_download_url: String,
    size: u64,
    digest: String,
}

fn url(tag: &str, name: &str) -> String {
    format!("https://github.com/{REPOSITORY}/releases/download/{tag}/{name}")
}

fn tag(id: &PackageId, version: &Version) -> Result<String> {
    if !id.as_str().starts_with("rusthost-") || !version.pre.is_empty() || !version.build.is_empty()
    {
        return Err(invalid());
    }
    Ok(format!("{id}-v{version}"))
}

async fn release(fetcher: &Fetcher, endpoint: &str) -> Result<Release> {
    let address = format!("https://api.github.com/repos/{REPOSITORY}");
    let repo: Repository = serde_json::from_slice(&fetcher.github_api(&address, API_LIMIT).await?)
        .map_err(|_invalid| invalid())?;
    if repo.id != REPOSITORY_ID || repo.full_name != REPOSITORY {
        return Err(invalid());
    }
    let bytes = fetcher.github_api(endpoint, API_LIMIT).await?;
    serde_json::from_slice(&bytes).map_err(|_invalid| invalid())
}

impl Release {
    fn catalogue_asset(&self) -> Result<(&Asset, PackageId, Version)> {
        let (id, version) = self.tag_name.rsplit_once("-v").ok_or_else(invalid)?;
        let id = id.parse().map_err(|_invalid| invalid())?;
        let version = version.parse().map_err(|_invalid| invalid())?;
        let asset = self.asset(&tag(&id, &version)?, CATALOGUE)?;
        if asset.size > MAX_CATALOGUE_BYTES {
            return Err(invalid());
        }
        Ok((asset, id, version))
    }

    fn asset(&self, expected: &str, name: &str) -> Result<&Asset> {
        if !self.author.is_actions()
            || self.draft
            || self.prerelease
            || !self.immutable
            || self.published_at.is_empty()
            || self.tag_name != expected
            || self.html_url != format!("https://github.com/{REPOSITORY}/releases/tag/{expected}")
        {
            return Err(invalid());
        }
        let mut found = self.assets.iter().filter(|asset| asset.name == name);
        let asset = found.next().ok_or_else(invalid)?;
        if !asset.uploader.is_actions()
            || found.next().is_some()
            || asset.size == 0
            || asset.state != "uploaded"
            || asset.browser_download_url != url(expected, name)
            || !asset.digest.strip_prefix("sha256:").is_some_and(is_sha256)
        {
            return Err(invalid());
        }
        Ok(asset)
    }
}

impl Asset {
    fn check(&self, size: u64, digest: &str) -> Result<()> {
        if self.size == size && self.digest.strip_prefix("sha256:") == Some(digest) {
            Ok(())
        } else {
            Err(invalid())
        }
    }
}

pub(super) fn parse(bytes: &[u8]) -> Result<Catalogue> {
    let (catalogue, skipped) = Catalogue::parse(bytes).map_err(|_invalid| invalid())?;
    if !skipped.is_empty()
        || catalogue.serial == 0
        || catalogue.plugins.is_empty()
        || catalogue.publisher.name != "RustHost"
        || catalogue.publisher.homepage != Some(format!("https://github.com/{REPOSITORY}"))
    {
        return Err(invalid());
    }
    for entry in &catalogue.plugins {
        if entry.releases.is_empty() {
            return Err(invalid());
        }
        for item in &entry.releases {
            let tag = tag(&entry.id, &item.version)?;
            let mut targets = BTreeSet::new();
            for artifact in &item.artifacts {
                let target = &artifact.target;
                let name = format!("{}-{}-{target}.rhp", entry.id, item.version);
                if target.is_empty()
                    || !target
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
                    || !targets.insert(target)
                    || artifact.size == 0
                    || artifact.url != url(&tag, &name)
                {
                    return Err(invalid());
                }
            }
            if targets.is_empty() {
                return Err(invalid());
            }
        }
    }
    Ok(catalogue)
}

pub(in crate::plugins) struct VerifiedCatalogue {
    pub(super) catalogue: Catalogue,
    bytes: Vec<u8>,
}

impl VerifiedCatalogue {
    pub(super) fn bytes(&self) -> &[u8] {
        &self.bytes
    }
}

pub(in crate::plugins) async fn catalogue(fetcher: &Fetcher) -> Result<VerifiedCatalogue> {
    let release = release(fetcher, &latest()).await?;
    let (asset, _, _) = release.catalogue_asset()?;
    let bytes = fetcher
        .read(&asset.browser_download_url, asset.size)
        .await?;
    super::install::blocking(move || verify(&release, bytes)).await
}

fn verify(release: &Release, bytes: Vec<u8>) -> Result<VerifiedCatalogue> {
    let (asset, id, version) = release.catalogue_asset()?;
    asset.check(
        u64::try_from(bytes.len()).map_err(|_invalid| invalid())?,
        &sha256(&bytes),
    )?;
    let catalogue = parse(&bytes)?;
    let item = catalogue
        .entry(&id)
        .and_then(|entry| entry.releases.iter().find(|item| item.version == version))
        .ok_or_else(invalid)?;
    if item.artifacts.len().saturating_add(1) != release.assets.len() {
        return Err(invalid());
    }
    for artifact in &item.artifacts {
        let name = format!("{id}-{version}-{}.rhp", artifact.target);
        release
            .asset(&release.tag_name, &name)?
            .check(artifact.size, &artifact.sha256)?;
    }
    Ok(VerifiedCatalogue { catalogue, bytes })
}

/// Check the exact tag again, including when installing a retained version.
pub(super) async fn check(
    fetcher: &Fetcher,
    candidate: &Candidate,
    listing: &Listing,
) -> Result<()> {
    let tag = tag(&candidate.id, &candidate.version)?;
    let name = format!(
        "{}-{}-{}.rhp",
        candidate.id, candidate.version, listing.target
    );
    let address = format!("https://api.github.com/repos/{REPOSITORY}/releases/tags/{tag}");
    let release = release(fetcher, &address).await?;
    let asset = release.asset(&tag, &name)?;
    if asset.browser_download_url != listing.url {
        return Err(invalid());
    }
    asset.check(candidate.size, &listing.sha256)
}

#[cfg(test)]
#[path = "../../tests/unit/plugins/github.rs"]
mod tests;
