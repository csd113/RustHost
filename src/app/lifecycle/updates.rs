//! Operator-initiated release discovery. Only a package pinned by the current
//! deployment chooses the source. The browser selects a digest, never a URL.

use std::{fs::File, sync::Arc, time::Duration};

use rusthost_package::{
    Version, VersionReq,
    container::sums::{Hashing, is_sha256},
    id::PackageId,
    manifest::app::HOST_API,
};
use serde::{Deserialize, Serialize};
use tokio_util::sync::CancellationToken;

use super::{activate::Host, install::AppPackageRequest};
use crate::app::{
    record::Approved,
    views::{AppPlan, ChangeKind},
};
use crate::plugins::{
    failure::{CONFLICT, NOT_TRUSTED, Result, SOURCE_FAILED, code, failed, refuse},
    installation::{
        fetch::Fetcher,
        install::{Phase, blocking, unless_cancelled},
        sources::catalogue_url,
    },
    plugin::lock,
    views::plain_text,
};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Catalogue {
    id: PackageId,
    releases: Vec<Artifact>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Artifact {
    version: Version,
    engine: VersionReq,
    api: VersionReq,
    #[serde(default)]
    notes: String,
    url: String,
    size: u64,
    sha256: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Release {
    pub version: Version,
    pub notes: String,
    pub size: u64,
    pub sha256: String,
    pub newer: bool,
}

pub(super) struct Offer {
    basis: Approved,
    release: Release,
    url: String,
}

fn package_url(source: &str, url: &str) -> bool {
    let prefix = source.strip_prefix("https://").map_or_else(
        || format!("https://github.com/{source}/releases/download/"),
        |site| format!("https://{}/", site.split('/').next().unwrap_or_default()),
    );
    url.len() <= 2048
        && std::path::Path::new(url)
            .extension()
            .is_some_and(|ext| ext.eq_ignore_ascii_case("rha"))
        && url.strip_prefix(&prefix).is_some_and(|path| {
            path.split('/').all(|part| {
                !part.is_empty()
                    && !part.starts_with('.')
                    && part
                        .bytes()
                        .all(|c| c.is_ascii_alphanumeric() || b"-_.+".contains(&c))
            })
        })
}

fn select(bytes: &[u8], source: &str, app: Approved, max: u64) -> Result<Offer> {
    let catalogue: Catalogue = serde_json::from_slice(bytes).map_err(|error| {
        refuse(SOURCE_FAILED, format!(
            "invalid application catalogue at line {}, column {}. Check the release fields and version ranges",
            error.line(), error.column()
        ))
    })?;
    if catalogue.id != app.id {
        return Err(refuse(
            NOT_TRUSTED,
            "the catalogue is for another application",
        ));
    }
    let engine = Version::parse(crate::version::package_version())
        .map_err(failed("Invalid engine version"))?;
    let api = Version::new(HOST_API.0.into(), HOST_API.1.into(), 0);
    let mut seen = std::collections::BTreeSet::new();
    let mut best: Option<Artifact> = None;
    for item in catalogue.releases {
        if !is_sha256(&item.sha256)
            || item.size == 0
            || !package_url(source, &item.url)
            || !seen.insert(item.version.clone())
        {
            return Err(refuse(
                SOURCE_FAILED,
                "invalid or repeated release. Check the .rha origin, size, version and SHA-256",
            ));
        }
        if item.engine.matches(&engine)
            && item.api.matches(&api)
            && item.version.pre.is_empty()
            && item.size <= max
            && best
                .as_ref()
                .is_none_or(|other| item.version.cmp_precedence(&other.version).is_gt())
        {
            best = Some(item);
        }
    }
    let best = best.ok_or_else(|| {
        refuse(
            code::INCOMPATIBLE,
            format!(
                "no stable release fits engine {engine}, API {api} and the {max}-byte package limit"
            ),
        )
    })?;
    Ok(Offer {
        release: Release {
            newer: best.version.cmp_precedence(&app.version).is_gt(),
            version: best.version,
            notes: plain_text(&best.notes),
            size: best.size,
            sha256: best.sha256,
        },
        basis: app,
        url: best.url,
    })
}

async fn transfer<T>(
    cancel: &CancellationToken,
    work: impl Future<Output = Result<T>>,
) -> Result<T> {
    tokio::time::timeout(Duration::from_mins(5), unless_cancelled(cancel, work))
        .await
        .map_err(|_elapsed| {
            refuse(
                SOURCE_FAILED,
                "the update source took longer than five minutes",
            )
        })?
}

impl Host {
    pub(super) fn offer_for(&self, app: &Approved) -> Option<Release> {
        lock(&self.offer)
            .as_ref()
            .filter(|offer| offer.basis == *app)
            .map(|offer| offer.release.clone())
    }

    pub(crate) async fn check_updates(
        self: &Arc<Self>,
        phase: &Phase,
        cancel: &CancellationToken,
    ) -> Result<()> {
        let _transfer = self.transfers.lock().await;
        let guard = self.changes.lock().await;
        *lock(&self.offer) = None;
        let host = Arc::clone(self);
        let (app, source) = blocking(move || {
            let app = host
                .deployment()?
                .app
                .ok_or_else(|| refuse(CONFLICT, "no installed application"))?;
            let source = host
                .inspect(Some(&app))?
                .manifest
                .update_source
                .filter(|_| app.package.is_some())
                .ok_or_else(|| {
                    refuse(CONFLICT, "no approved update source. Use a local .rha file")
                })?;
            Ok((app, source))
        })
        .await?;
        drop(guard);
        phase(
            format!(
                "Resolving compatible releases for {} {}",
                app.id, app.version
            ),
            None,
        );
        let url = catalogue_url(&source)?;
        let mut bytes = Vec::new();
        transfer(
            cancel,
            Fetcher::new()?.app_file(&url, 512 * 1024, &mut bytes, |_| {}),
        )
        .await?;
        let offer = select(&bytes, &source, app, self.limits().compressed)?;
        let _guard = self.changes.lock().await;
        if self.deployment()?.app.as_ref() != Some(&offer.basis) {
            return Err(refuse(
                CONFLICT,
                "the application changed during the update check. Check again",
            ));
        }
        phase(
            format!(
                "Latest compatible version of {} is {}",
                offer.basis.id, offer.release.version
            ),
            Some(1.0),
        );
        *lock(&self.offer) = Some(offer);
        Ok(())
    }

    pub(crate) async fn download_update(
        self: &Arc<Self>,
        digest: &str,
        phase: Phase,
        cancel: &CancellationToken,
    ) -> Result<AppPlan> {
        let _transfer = self.transfers.lock().await;
        let guard = self.changes.lock().await;
        let app = self.deployment()?.app;
        let reviewed = lock(&self.shown)
            .as_ref()
            .map(|shown| shown.plan.plan.clone());
        let (release, url) = lock(&self.offer)
            .as_ref()
            .filter(|offer| {
                Some(&offer.basis) == app.as_ref()
                    && offer.release.sha256 == digest
                    && offer.release.newer
            })
            .map(|offer| (offer.release.clone(), offer.url.clone()))
            .ok_or_else(|| {
                refuse(
                    CONFLICT,
                    "check for updates again before downloading a newer release",
                )
            })?;
        self.records.check_parents()?;
        self.check_room(release.size, "the download needs")?;
        let staging = self.staging_folder()?;
        let file = staging.path().join("update.rha");
        let mut output =
            Hashing::new(File::create_new(&file).map_err(failed("Cannot stage the download"))?);
        drop(guard);
        let label = format!("Downloading application {}", release.version);
        phase(label.clone(), Some(0.0));
        let mut last = 0;
        let report = |done: u64| {
            let percent = done.saturating_mul(100) / release.size;
            if percent == last {
                return;
            }
            last = percent;
            phase(
                label.clone(),
                Some(f64::from(u32::try_from(percent).unwrap_or(100)) / 100.0),
            );
        };
        transfer(
            cancel,
            Fetcher::new()?.app_file(&url, release.size, &mut output, report),
        )
        .await?;
        phase(format!("Verifying application {}", release.version), None);
        let (saved, hash, size) = output.finish();
        drop(saved);
        if hash != digest || size != release.size {
            return Err(refuse(
                NOT_TRUSTED,
                "the downloaded package size or SHA-256 differs from the catalogue",
            ));
        }
        let _guard = self.changes.lock().await;
        let still_reviewing = lock(&self.shown)
            .as_ref()
            .map(|shown| shown.plan.plan.clone());
        if self.deployment()?.app != app || reviewed != still_reviewing {
            return Err(refuse(
                CONFLICT,
                "the application or its review changed during the download. Check again",
            ));
        }
        if cancel.is_cancelled() {
            return Err(super::install::cancelled());
        }
        let request = AppPackageRequest {
            file,
            kind: ChangeKind::Update,
            trust_key: None,
        };
        let (host, cancel) = (Arc::clone(self), cancel.clone());
        blocking(move || {
            let _staging = staging;
            host.stage(&request, None, &phase, &cancel, Some(&release))
        })
        .await
    }
}
