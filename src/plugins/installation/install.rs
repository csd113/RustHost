//! Installing and updating, in two steps.
//!
//! `prepare` obtains, checks and unpacks every package and describes them.
//! Nothing from them runs and nothing installed changes. `commit` activates
//! them one by one, and puts the previous version back if one does not start.

use std::{
    collections::{BTreeMap, BTreeSet},
    fs, io,
    path::{Path, PathBuf},
    sync::{Arc, MutexGuard},
    time::Duration,
};

use rusthost_package::{
    Version,
    catalogue::{Artifact, Entry as CatalogueEntry, Release},
    container::{Work, sums::Hashing},
    id::{OperationId, PackageId},
    manifest::{CallerKind, HostCapability, PluginDependency},
    plugin::{EXTENSION, PluginPackage},
    signature::PublisherKey,
    units::format_size,
};
use rusthost_plugin::protocol::PROTOCOL;
use serde::{Deserialize, Serialize};
use tokio::{task::spawn_blocking, time::Instant};
use tokio_util::sync::CancellationToken;

use super::{
    app_dependencies, compatibility, github,
    resolve::{Candidate, Listing, Origin, Present, Situation, resolve},
    sources::{Offer, SourceId, Sources, show_key},
    store::{Approvals, Record, Store, remove_dir, retire_folder},
};
use crate::plugins::{
    calls::grant::PluginGrant,
    endpoint::random_name,
    engine::{Entry, Inactive},
    failure::{
        CONFLICT, CallError, DEPENDENCY, NOT_FOUND, NOT_TRUSTED, PACKAGE_INVALID, Result,
        SETTINGS_INVALID, code, failed, invalid_package, refuse,
    },
    integrations::backup,
    manage::{Manager, Reservation, Scope},
    plugin::{Plugin, lock},
    supervision::process::Process,
    views::{
        AffectedPlugin, Change, DependencyView, InstallResult, OperationView, Plan, PlanItem,
        plain_text, trust_label,
    },
};
use crate::{
    app::{lifecycle::activate::Host, record::Approved},
    host::config::package::SettingsFile,
    platform::storage::{files, layout, private_dir::restrict_to_owner},
};

const LOCAL_FILE: &str = "local file";
/// A prepared installation is deleted after this time.
const MAX_AGE: Duration = Duration::from_mins(10);
const MAX_PREPARED: usize = 4;
const PROBE_STOP: Duration = Duration::from_secs(5);

/// Reports what is happening, with a fraction if it was measured.
pub type Phase = Arc<dyn Fn(String, Option<f64>) + Send + Sync>;

/// What the operator wants to install.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Wanted {
    /// A package file or an unpacked package folder.
    File(PathBuf),
    /// A version from a catalogue: the newest, unless one is named.
    Plugin {
        id: PackageId,
        #[serde(default)]
        version: Option<Version>,
        /// Needed only if several publishers offer the same ID.
        source: Option<String>,
    },
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PrepareRequest {
    pub wanted: Vec<Wanted>,
    /// Optional dependencies to install as well.
    #[serde(default)]
    pub with: BTreeSet<PackageId>,
    /// Download the catalogues first, instead of using what is known already.
    #[serde(default)]
    pub refresh: bool,
    /// A publisher the operator trusts from now on, to accept its files.
    #[serde(default)]
    pub trust_key: Option<PublisherKey>,
}

/// Something in a plan that needs an answer of its own, next to the general yes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Consent {
    /// Trust packages that nobody signed.
    Unverified,
    /// Reuse saved data whose ownership could not be verified for this package.
    ReuseData,
    /// Go back to older versions than the ones that are installed.
    Downgrade,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CommitRequest {
    pub plan: String,
    /// Enable plugins that were not installed before.
    pub enable: bool,
    /// Optional host services to withhold.
    #[serde(default)]
    pub without: BTreeSet<HostCapability>,
    /// What the operator accepts beyond the plan itself.
    #[serde(default)]
    pub accept: BTreeSet<Consent>,
}

/// What to install, in the order of activation.
struct Choice {
    application: Result<Option<Approved>>,
    entries: BTreeMap<PackageId, Entry>,
    candidates: Vec<Candidate>,
    /// The opened local packages.
    files: BTreeMap<PackageId, PluginPackage>,
}

/// A checked package that is unpacked next to the installed ones.
pub struct Staged {
    grants: BTreeMap<PackageId, PluginGrant>,
    candidate: Candidate,
    package: PluginPackage,
    folder: PathBuf,
}

/// Deleted when dropped.
pub struct StagingFolder(PathBuf);

impl StagingFolder {
    pub fn create(path: PathBuf) -> io::Result<Self> {
        let parent = path
            .parent()
            .ok_or_else(|| io::Error::other("missing staging directory"))?;
        files::check_dirs(parent, 3)?;
        files::create_dir_all(parent)?;
        fs::create_dir(&path)?;
        let folder = Self(path);
        restrict_to_owner(&folder.0)?;
        Ok(folder)
    }

    pub fn path(&self) -> &Path {
        &self.0
    }

    /// Finish explicit cleanup on a blocking worker before acknowledging it.
    pub fn remove(mut self) -> io::Result<()> {
        remove_dir(&self.0)?;
        self.0.clear();
        Ok(())
    }
}

impl Drop for StagingFolder {
    fn drop(&mut self) {
        if !self.0.as_os_str().is_empty() {
            retire_folder(std::mem::take(&mut self.0), None);
        }
    }
}

/// A plan that waits for the operator.
pub struct Prepared {
    created: Instant,
    plan: Plan,
    staged: Vec<Staged>,
    /// Only the activations that supplied this review's checks and warnings.
    basis: BTreeMap<PackageId, (Record, bool)>,
    transitions: Arc<[PublisherChange]>,
    /// The application and grants used for the impact warnings.
    application: Result<Option<Approved>>,
    /// Trusted from now on, once this is confirmed.
    trust_key: Option<PublisherKey>,
    _folder: StagingFolder,
    _expiry: tokio_util::sync::DropGuard,
}

/// Recheck the reviewed source at the point of spawning an unpublished
/// candidate. The same guard serializes source edits and record publication.
pub(in crate::plugins) struct SpawnApproval {
    manager: Arc<Manager>,
    candidate: Candidate,
    previous: Option<Record>,
    transitions: Arc<[PublisherChange]>,
}

impl SpawnApproval {
    pub(in crate::plugins) fn check(&self) -> Result<MutexGuard<'_, ()>> {
        self.manager
            .trusted(&self.candidate, self.previous.as_ref(), &self.transitions)
    }

    fn before_replacement(&self) -> Result<(bool, bool)> {
        let manager = &self.manager;
        let store = &manager.engine.store;
        let id = &self.candidate.id;
        store.check_record(id, self.previous.as_ref())?;
        drop(self.check()?);
        let downgrade = self
            .previous
            .as_ref()
            .is_some_and(|record| manager.newer_version(record, &self.candidate).is_some());
        let installed = files::check_dir(&store.package_dir(id))
            .map_err(failed("Cannot inspect the current package"))?;
        Ok((downgrade, installed))
    }
}

/// Decide who made a local package.
///
/// # Errors
/// Refuses a wrong signature, a revoked key and an unknown publisher.
fn judge(
    package: &PluginPackage,
    sources: &Sources,
    trust_key: Option<&PublisherKey>,
) -> Result<Option<PublisherKey>> {
    if !package.is_signed() {
        return Ok(None);
    }
    let id = &package.manifest.id;
    let claimed = package.claimed_key_id();
    let mut known = claimed
        .as_deref()
        .map_or_else(Vec::new, |short_id| sources.candidates(short_id));
    known.extend(trust_key.cloned());
    let signer = known
        .iter()
        .find(|key| package.verify_signature(key).is_ok());
    match signer {
        Some(key) => sources.check_signer(id, key).map(|()| Some(key.clone())),
        None if known.is_empty() => Err(refuse(
            NOT_TRUSTED,
            format!(
                "{id} lists an unknown publisher (key ID {}). To verify the signature, \
                 provide the full public key from a trusted source. Confirming installation \
                 saves the matching key for future packages, even if the plugin fails to start",
                claimed.as_deref().unwrap_or("(unreadable)")
            ),
        )),
        None => Err(refuse(
            NOT_TRUSTED,
            format!("the signature of {id} is not valid"),
        )),
    }
}

/// Packages in a catalogue that run on this computer, best build first.
pub fn compatible(entry: &CatalogueEntry) -> impl Iterator<Item = (&Release, &Artifact)> {
    let targets = compatibility::targets();
    entry.releases.iter().filter_map(move |release| {
        let artifact = targets.iter().find_map(|target| {
            release.artifacts.iter().find(|artifact| {
                artifact.target == *target
                    && compatibility::problem(target, &release.protocol).is_none()
            })
        })?;
        Some((release, artifact))
    })
}

pub fn candidates(offers: &[Offer]) -> Vec<Candidate> {
    offers
        .iter()
        .flat_map(|offer| {
            offer.catalogue.plugins.iter().flat_map(move |entry| {
                compatible(entry).map(move |(release, artifact)| Candidate {
                    id: entry.id.clone(),
                    version: release.version.clone(),
                    publisher: offer.key.clone(),
                    needs: release.plugins.clone(),
                    origin: Origin::Catalogue(Listing {
                        source: offer.source.clone(),
                        url: artifact.url.clone(),
                        sha256: artifact.sha256.clone(),
                        target: artifact.target.clone(),
                        protocols: release.protocol.iter().copied().collect(),
                        host: release.host.clone(),
                        notes: release.notes.clone(),
                    }),
                    size: artifact.size,
                })
            })
        })
        .collect()
}

pub fn installed(entries: &BTreeMap<PackageId, Entry>) -> BTreeMap<PackageId, Present> {
    entries
        .values()
        .filter(|entry| entry.record.installed)
        .map(|entry| {
            let needs = entry.needs().unwrap_or_default().to_vec();
            let present = Present {
                version: entry.record.version.clone(),
                publisher: entry.record.publisher.clone(),
                source: entry.record.source.clone(),
                needs,
            };
            (entry.record.id.clone(), present)
        })
        .collect()
}

/// The newest version a catalogue has for a plugin, or the one the operator
/// named. An installed plugin only gets versions of its own publisher, and older
/// ones only by name.
pub fn newest<'a>(
    id: &PackageId,
    source: Option<&str>,
    version: Option<&Version>,
    present: Option<&Present>,
    offers: &'a [Candidate],
    sources: &Sources,
) -> Result<Option<&'a Candidate>> {
    let from_source = |candidate: &&Candidate| match &candidate.origin {
        Origin::Catalogue(listing) => source.is_none_or(|wanted| wanted == listing.source.name),
        Origin::File => false,
    };
    let matching: Vec<&Candidate> = offers
        .iter()
        .filter(|candidate| candidate.id == *id && candidate.version.pre.is_empty())
        .filter(from_source)
        .filter(|candidate| {
            let is_wanted = version.is_none_or(|version| candidate.version == *version);
            is_wanted
                && present.is_none_or(|present| {
                    (version.is_some()
                        || candidate.version.cmp_precedence(&present.version).is_gt())
                        && same_publisher(
                            (present.publisher.as_ref(), present.source.as_ref()),
                            candidate,
                            sources,
                        )
                })
        })
        .collect();
    let publishers: BTreeSet<Option<&PublisherKey>> = matching
        .iter()
        .map(|candidate| candidate.publisher.as_ref())
        .collect();
    if present.is_none() && publishers.len() > 1 {
        return Err(refuse(
            CONFLICT,
            format!("several publishers offer {id}; choose one source"),
        ));
    }
    // Build metadata breaks ties between offers, but never turns an
    // equal-precedence build into an upgrade of the installed version.
    Ok(matching
        .into_iter()
        .max_by(|a, b| a.compare_update(b, present)))
}

/// Whether `new` may continue what `old` installed from a source.
fn same_publisher(
    (old, source): (Option<&PublisherKey>, Option<&SourceId>),
    candidate: &Candidate,
    sources: &Sources,
) -> bool {
    match (old, candidate.publisher.as_ref()) {
        (None, None) => source == candidate.source(),
        (Some(old), Some(new)) => {
            old == new || sources.is_successor(source, candidate.source(), old, new)
        }
        _ => false,
    }
}

/// Why no catalogue has a version of `id` to install.
fn not_offered(
    id: &PackageId,
    version: Option<&Version>,
    present: Option<&Present>,
    offers: &[Offer],
    refreshed: bool,
) -> CallError {
    let is_listed = offers
        .iter()
        .any(|offer| offer.catalogue.plugins.iter().any(|entry| entry.id == *id));
    let reason = match present {
        _ if let Some(version) = version => {
            format!("no trusted source offers {id} {version} from its publisher for this computer")
        }
        Some(present) => format!(
            "{id} {} is the newest version known from its publisher",
            present.version
        ),
        None if is_listed => format!(
            "no stable version of {id} is offered for this computer ({}, plugin protocol {PROTOCOL})",
            compatibility::main_target()
        ),
        None => format!("no trusted source offers {id}"),
    };
    let advice = if refreshed {
        ""
    } else {
        "; check for updates first"
    };
    refuse(NOT_FOUND, format!("{reason}{advice}"))
}

/// Whether `candidate` may replace what is installed. An older version may, if
/// the operator confirms that: see [`check_confirmation`].
fn check_replacement(candidate: &Candidate, record: &Record, sources: &Sources) -> Result<()> {
    let id = &candidate.id;
    if !record.installed || continues(record, candidate, sources) {
        return Ok(());
    }
    let show = |key: &Option<PublisherKey>, source: Option<&SourceId>| {
        key.as_ref().map_or_else(
            || {
                if source.is_some_and(SourceId::is_official) {
                    github::REPOSITORY.to_owned()
                } else {
                    "unsigned".to_owned()
                }
            },
            show_key,
        )
    };
    Err(refuse(
        NOT_TRUSTED,
        format!(
            "RustHost won’t replace {id} with a package from another publisher.\n\
             Installed publisher: {}\n\
             Package publisher: {}\n\
             To switch publishers, remove the plugin first. Settings, secrets and state are kept",
            show(&record.publisher, record.source.as_ref()),
            show(&candidate.publisher, candidate.source())
        ),
    ))
}

/// Whether a publisher is the one of an installed or removed plugin.
pub(super) fn continues(record: &Record, candidate: &Candidate, sources: &Sources) -> bool {
    let old = (record.publisher.as_ref(), record.source.as_ref());
    same_publisher(old, candidate, sources)
}

/// Wait for `download` until the operator cancels. Only for work that changes
/// nothing and may be dropped at any time.
pub async fn unless_cancelled<T>(
    cancel: &CancellationToken,
    download: impl Future<Output = Result<T>>,
) -> Result<T> {
    tokio::select! {
        biased;
        () = cancel.cancelled() => Err(cancelled()),
        outcome = download => outcome,
    }
}

fn preparation_error(cancel: &CancellationToken, error: rusthost_package::Error) -> CallError {
    if cancel.is_cancelled() {
        cancelled()
    } else {
        invalid_package(error)
    }
}

fn cancelled() -> CallError {
    refuse(code::CANCELLED, "cancelled; nothing was installed")
}

/// Run blocking file work on its own thread.
pub async fn blocking<T: Send + 'static>(
    work: impl FnOnce() -> Result<T> + Send + 'static,
) -> Result<T> {
    spawn_blocking(work)
        .await
        .map_err(failed("The operation stopped unexpectedly"))?
}

fn scope(staged: &[Staged], entries: &BTreeMap<PackageId, Entry>) -> Scope {
    let targets = staged
        .iter()
        .map(|item| item.candidate.id.clone())
        .collect();
    let dependencies = staged
        .iter()
        .flat_map(|item| item.candidate.needs.iter().map(|need| need.id.clone()))
        .collect();
    Scope::for_change(entries, &targets, Some(&dependencies))
}

/// Recompute the scope so new callers and repaired activations both count.
/// An unrelated restart does not change the operator's decision.
fn basis(
    staged: &[Staged],
    entries: &BTreeMap<PackageId, Entry>,
) -> Result<BTreeMap<PackageId, (Record, bool)>> {
    let mut basis = BTreeMap::new();
    for id in scope(staged, entries).exclusive {
        if let Some(entry) = entries.get(&id) {
            if entry.record.installed
                && entry.needs().is_none()
                && !staged.iter().any(|item| item.candidate.id == id)
            {
                return Err(refuse(
                    CONFLICT,
                    format!("Cannot verify the dependencies of {id}. Repair its package first"),
                ));
            }
            basis.insert(id, (entry.record.clone(), entry.plugin.is_ok()));
        }
    }
    Ok(basis)
}

/// Refresh all the offers used in a preview together. Even the first
/// download or an optional suggestion may have expired during later work.
fn verified_offers(staged: &[Staged], sources: &Sources) -> Result<Vec<Candidate>> {
    sources.check_current()?;
    let mut managed = staged
        .iter()
        .map(|item| &item.candidate)
        .filter(|candidate| candidate.source().is_some())
        .peekable();
    if managed.peek().is_none() {
        return Ok(Vec::new());
    }
    let offers = candidates(&sources.offers());
    for candidate in managed {
        if !offers.contains(candidate) {
            return Err(changed_catalogue());
        }
    }
    Ok(offers)
}

fn changed_catalogue() -> CallError {
    refuse(
        NOT_TRUSTED,
        "the catalogue changed. Prepare the installation again",
    )
}

/// Compare a downloaded package with its catalogue entry.
fn check_download(package: &PluginPackage, candidate: &Candidate) -> Result<()> {
    let Origin::Catalogue(listing) = &candidate.origin else {
        return Ok(());
    };
    let manifest = &package.manifest;
    let is_same = (&manifest.id, &manifest.version) == (&candidate.id, &candidate.version);
    let asks_same = (&manifest.host, &manifest.plugins) == (&listing.host, &candidate.needs);
    let compatible = manifest.target == listing.target
        && listing.protocols == manifest.protocol.iter().copied().collect();
    if !is_same || !asks_same || !compatible {
        return Err(refuse(
            PACKAGE_INVALID,
            format!(
                "{} is not what the catalogue of {} describes",
                candidate.id, listing.source.name
            ),
        ));
    }
    if listing.source.is_official() {
        if candidate.publisher.is_some() || package.is_signed() {
            return Err(refuse(
                NOT_TRUSTED,
                "unexpected signature in an official GitHub package",
            ));
        }
        return compatibility::check(manifest);
    }
    let signed = candidate
        .publisher
        .as_ref()
        .is_some_and(|key| package.verify_signature(key).is_ok());
    if signed {
        compatibility::check(manifest)
    } else {
        Err(refuse(
            NOT_TRUSTED,
            format!(
                "{} is not signed with the key of the source {}",
                candidate.id, listing.source.name
            ),
        ))
    }
}

fn source_name(origin: &Origin) -> &str {
    match origin {
        Origin::File => LOCAL_FILE,
        Origin::Catalogue(listing) => &listing.source.name,
    }
}

/// What `needs` ask for, and where each stands.
pub fn dependency_views<'a>(
    needs: impl Iterator<Item = (&'a PackageId, &'a PluginDependency)>,
    entries: &BTreeMap<PackageId, Entry>,
    planned: &[Staged],
    offers: &[Candidate],
    sources: &Sources,
) -> Vec<DependencyView> {
    needs
        .map(|(by, need)| {
            let grants = planned
                .iter()
                .find(|item| item.candidate.id == *by)
                .map(|item| &item.grants)
                .or_else(|| Some(&entries.get(by)?.record.approved.calls));
            let grant = grants.and_then(|calls| calls.get(&need.id));
            let matches = |item: &Candidate| {
                grant.is_some_and(|grant| {
                    grant.permits(item.publisher.as_ref(), item.source(), sources)
                })
            };
            let mut view = DependencyView {
                id: need.id.clone(),
                by: by.clone(),
                requirement: need.version.to_string(),
                publisher: grant.and_then(PluginGrant::publisher).cloned(),
                required: need.required,
                reason: need.reason.clone(),
                state: "not available".to_owned(),
                version: None,
                source: None,
                size: None,
            };
            let from = |view: &mut DependencyView, state: &str, candidate: &Candidate| {
                state.clone_into(&mut view.state);
                view.version = Some(candidate.version.clone());
                view.source = Some(source_name(&candidate.origin).to_owned());
                view.size = Some(candidate.size);
            };
            let present = entries.get(&need.id).filter(|entry| entry.record.installed);
            let offered = offers
                .iter()
                .filter(|offer| {
                    offer.id == need.id && need.version.matches(&offer.version) && matches(offer)
                })
                .max_by_key(|item| &item.version);
            if let Some(planned) = planned
                .iter()
                .map(|item| &item.candidate)
                .find(|planned| planned.id == need.id)
            {
                let state = if matches(planned) {
                    "will be installed"
                } else {
                    "will be installed, but calls are not approved"
                };
                from(&mut view, state, planned);
            } else if let Some(entry) = present {
                let record = &entry.record;
                let allowed = grant.is_some_and(|grant| {
                    grant.permits(record.publisher.as_ref(), record.source.as_ref(), sources)
                });
                let state = match (need.version.matches(&record.version), record.enabled) {
                    _ if !allowed => {
                        "installed, but calls are not approved for this publisher or source"
                    }
                    (false, _) => "installed, but the version does not fit",
                    (true, true) => "installed",
                    (true, false) => "installed, but disabled",
                };
                state.clone_into(&mut view.state);
                view.version = Some(record.version.clone());
                view.source = record.source.as_ref().map(|source| source.name.clone());
            } else if let Some(offered) = offered {
                from(&mut view, "available", offered);
            }
            view
        })
        .collect()
}

impl Manager {
    /// Check everything the operator wants to install, with its dependencies.
    /// Cancelling deletes what was downloaded.
    pub async fn prepare(
        self: &Arc<Self>,
        request: PrepareRequest,
        phase: Phase,
        cancel: &CancellationToken,
    ) -> Result<Plan> {
        if request.refresh {
            self.refresh(&request.wanted, &phase, cancel).await?;
        }
        phase("Checking packages".to_owned(), None);
        let trust_key = request.trust_key.clone();
        let manager = Arc::clone(self);
        let choosing = cancel.clone();
        let Choice {
            application,
            entries,
            candidates,
            mut files,
        } = blocking(move || manager.choose(&request, &choosing)).await?;
        let plan_id = random_name(6).map_err(failed("The installation could not be prepared"))?;
        let folder = layout::plugin_cache(&self.engine.environment.data_dir)
            .join("staging")
            .join(&plan_id);
        let staging = blocking(move || {
            StagingFolder::create(folder).map_err(failed("The installation could not be prepared"))
        })
        .await?;
        let mut staged = Vec::new();
        for candidate in candidates {
            let opened = files.remove(&candidate.id);
            let download = staging.0.join(format!("{}.{EXTENSION}", candidate.id));
            if opened.is_none() {
                unless_cancelled(cancel, self.download(&candidate, &download, &phase)).await?;
            }
            phase(
                format!("Checking {} {}", candidate.id, candidate.version),
                None,
            );
            let folder = staging.0.join(candidate.id.as_str());
            let limits = *self.engine.store.limits();
            let grants = reviewed_calls(&candidate, &staged, &entries, &self.sources());
            let checking = cancel.clone();
            let checked = blocking(move || {
                let mut work = Work::new(|_, _| !checking.is_cancelled());
                let package = match opened {
                    Some(package) => package,
                    None => PluginPackage::open_with_work(&download, &limits, &mut work)
                        .map_err(|error| preparation_error(&checking, error))?,
                };
                check_download(&package, &candidate)?;
                package
                    .unpack_with_work(&folder, &mut work)
                    .map_err(|error| preparation_error(&checking, error))?;
                Ok(Staged {
                    grants,
                    candidate,
                    package,
                    folder,
                })
            });
            staged.push(checked.await?);
        }
        if cancel.is_cancelled() {
            return Err(cancelled());
        }
        let manager = Arc::clone(self);
        let expiry = CancellationToken::new();
        let guard = expiry.clone().drop_guard();
        let prepared = blocking(move || {
            let reviewed = basis(&staged, &entries)?;
            if reviewed != basis(&staged, &manager.engine.entries())? {
                return Err(refuse(
                    CONFLICT,
                    "plugins changed during preparation. Review the installation again",
                ));
            }
            let sources = manager.sources().clone();
            let plan = manager.review_plan(plan_id, &staged, &entries, &application, &sources)?;
            let is_used = |key: &PublisherKey| {
                staged
                    .iter()
                    .any(|staged| staged.candidate.publisher.as_ref() == Some(key))
            };
            let store = &manager.engine.store;
            Ok(Prepared {
                created: Instant::now(),
                plan,
                trust_key: trust_key.filter(is_used),
                transitions: reviewed_changes(&staged, &entries, &application, &sources, store)?,
                staged,
                basis: reviewed,
                application,
                _folder: staging,
                _expiry: guard,
            })
        })
        .await?;
        if cancel.is_cancelled() {
            return Err(cancelled());
        }
        let plan = prepared.plan.clone();
        self.keep(prepared, expiry);
        Ok(plan)
    }

    fn review_plan(
        &self,
        id: String,
        staged: &[Staged],
        entries: &BTreeMap<PackageId, Entry>,
        application: &Result<Option<Approved>>,
        sources: &Sources,
    ) -> Result<Plan> {
        let offers = verified_offers(staged, sources)?;
        let needs = staged.iter().flat_map(|staged| {
            let needs = staged.package.manifest.plugins.iter();
            needs.map(|need| (&staged.candidate.id, need))
        });
        self.check_installed_providers(staged, entries)?;
        Ok(Plan {
            id,
            dependencies: dependency_views(needs, entries, staged, &offers, sources),
            items: staged
                .iter()
                .map(|item| self.describe(item, staged, entries, application, sources))
                .collect::<Result<_>>()?,
        })
    }

    /// Required calls to providers outside the plan use their actual grants.
    /// Replacements are checked in `affected_by`, including old callers.
    fn check_installed_providers(
        &self,
        staged: &[Staged],
        entries: &BTreeMap<PackageId, Entry>,
    ) -> Result<()> {
        for caller in staged {
            for need in &caller.package.manifest.plugins {
                if !need.required || staged.iter().any(|other| other.candidate.id == need.id) {
                    continue;
                }
                let provider = entries
                    .get(&need.id)
                    .and_then(|entry| entry.plugin.as_ref().ok());
                let grant = caller.grants.get(&need.id);
                let (Some(provider), Some(grant)) = (provider, grant) else {
                    return Err(refuse(
                        DEPENDENCY,
                        format!("{} needs an approved {}", caller.candidate.id, need.id),
                    ));
                };
                self.engine
                    .check_recipient(grant, provider, CallerKind::Plugin)?;
            }
        }
        Ok(())
    }

    /// Open the local files and find out what else is needed.
    fn choose(&self, request: &PrepareRequest, cancel: &CancellationToken) -> Result<Choice> {
        let entries = self.engine.entries();
        let present = installed(&entries);
        let sources = self.sources().clone();
        sources.check_current()?;
        // Naming a catalogue item requests a download. Local file review,
        // including uploads and an optional --with, never consults a warm cache.
        let online = request
            .wanted
            .iter()
            .any(|item| !matches!(item, Wanted::File(_)));
        let offers = if online {
            candidates(&sources.offers())
        } else {
            Vec::new()
        };
        let mut goals = BTreeMap::new();
        let mut files = BTreeMap::new();
        for wanted in &request.wanted {
            let candidate = match wanted {
                Wanted::File(path) => {
                    let mut work = Work::new(|_, _| !cancel.is_cancelled());
                    let package =
                        PluginPackage::open_with_work(path, self.engine.store.limits(), &mut work)
                            .map_err(|error| preparation_error(cancel, error))?;
                    let manifest = &package.manifest;
                    compatibility::check(manifest)?;
                    let candidate = Candidate {
                        id: manifest.id.clone(),
                        version: manifest.version.clone(),
                        publisher: judge(&package, &sources, request.trust_key.as_ref())?,
                        needs: manifest.plugins.clone(),
                        origin: Origin::File,
                        size: package.size(),
                    };
                    files.insert(candidate.id.clone(), package);
                    candidate
                }
                Wanted::Plugin {
                    id,
                    version,
                    source,
                } => {
                    let (current, version) = (present.get(id), version.as_ref());
                    let source = source.as_deref();
                    let found = newest(id, source, version, current, &offers, &sources)?;
                    found.cloned().ok_or_else(|| {
                        not_offered(id, version, current, &sources.offers(), request.refresh)
                    })?
                }
            };
            if let Some(entry) = entries.get(&candidate.id) {
                check_replacement(&candidate, &entry.record, &sources)?;
                let same = files
                    .get(&candidate.id)
                    .is_some_and(|package| package.digest() == entry.record.digest);
                if same && entry.record.installed && entry.plugin.is_ok() {
                    return Err(refuse(
                        CONFLICT,
                        format!(
                            "{} {} is already installed",
                            candidate.id, candidate.version
                        ),
                    ));
                }
            }
            let id = candidate.id.clone();
            if goals.insert(id.clone(), candidate).is_some() {
                return Err(refuse(CONFLICT, format!("select {id} only once")));
            }
        }
        let named: BTreeSet<PackageId> = goals.keys().cloned().collect();
        let situation = Situation {
            installed: present,
            offers,
            is_successor: &|source, other, old, new| sources.is_successor(source, other, old, new),
            target: &compatibility::main_target(),
        };
        let candidates = resolve(goals.into_values().collect(), &request.with, &situation)
            .map_err(|problems| refuse(DEPENDENCY, problems.join("\n")))?;
        for candidate in &candidates {
            let record = entries.get(&candidate.id).map(|entry| &entry.record);
            self.engine.store.check_record(&candidate.id, record)?;
            let newer = record.and_then(|record| self.newer_version(record, candidate));
            if let Some(newer) = newer.filter(|_| !named.contains(&candidate.id)) {
                return Err(refuse(
                    DEPENDENCY,
                    format!(
                        "{0} {1} is required, but version {newer} left saved data. \
                         Request {0}@{1} explicitly to review the downgrade. Deleting the \
                         saved data instead is permanent",
                        candidate.id, candidate.version
                    ),
                ));
            }
        }
        Ok(Choice {
            application: self.app.approved_application(),
            entries,
            candidates,
            files,
        })
    }

    async fn download(&self, candidate: &Candidate, path: &Path, phase: &Phase) -> Result<()> {
        let sources = self.sources().clone();
        let offered = candidate.clone();
        blocking(move || Self::check_offer(&offered, &sources)).await?;
        let Origin::Catalogue(listing) = &candidate.origin else {
            return Err(refuse(NOT_FOUND, "a package file is missing"));
        };
        let max = self.engine.store.limits().compressed;
        if candidate.size > max {
            return Err(refuse(
                PACKAGE_INVALID,
                format!(
                    "{} is larger than [packages] max_plugin_size = {}",
                    candidate.id,
                    format_size(max)
                ),
            ));
        }
        if listing.source.is_official() {
            github::check(self.fetcher()?, candidate, listing).await?;
        }
        let text = format!("Downloading {} {}", candidate.id, candidate.version);
        phase(text.clone(), None);
        let file = fs::File::create(path).map_err(failed("The download could not be saved"))?;
        let mut output = Hashing::new(io::BufWriter::new(file));
        let mut percent = 0;
        let report = |received: u64| {
            let now = received.saturating_mul(100) / candidate.size.max(1);
            if now > percent {
                percent = now;
                let fraction = u32::try_from(now.min(100)).unwrap_or(100);
                phase(text.clone(), Some(f64::from(fraction) / 100.0));
            }
        };
        self.fetcher()?
            .download(&listing.url, candidate.size, &mut output, report)
            .await
            .map_err(|mut error| {
                error.message = format!(
                    "{} {} could not be downloaded: {}",
                    candidate.id, candidate.version, error.message
                );
                error
            })?;
        let (writer, digest, size) = output.finish();
        writer
            .into_inner()
            .map_err(|error| failed("The download could not be saved")(error.into_error()))?;
        if digest != listing.sha256 || size != candidate.size {
            return Err(refuse(
                NOT_TRUSTED,
                format!(
                    "the download of {} does not match its catalogue; nothing was installed",
                    candidate.id
                ),
            ));
        }
        Ok(())
    }

    /// The version that is installed, or that left settings or state behind, if
    /// it is newer than `candidate`. That another publisher made the removed one
    /// is a separate question, and no reason to be silent about this one.
    fn newer_version(&self, record: &Record, candidate: &Candidate) -> Option<Version> {
        let is_concerned = record.installed || self.engine.store.has_kept_data(&record.id);
        (is_concerned && candidate.version.cmp_precedence(&record.version).is_lt())
            .then(|| record.version.clone())
    }

    fn describe(
        &self,
        staged: &Staged,
        plan: &[Staged],
        entries: &BTreeMap<PackageId, Entry>,
        application: &Result<Option<Approved>>,
        sources: &Sources,
    ) -> Result<PlanItem> {
        let (candidate, manifest) = (&staged.candidate, &staged.package.manifest);
        let id = &candidate.id;
        let record = entries.get(id).map(|entry| &entry.record);
        let active = record.filter(|record| record.installed);
        let newer = record.and_then(|record| self.newer_version(record, candidate));
        let change = match active {
            _ if let Some(from) = newer => Change::Downgrade { from },
            None => Change::Install,
            Some(record) if record.version.cmp_precedence(&candidate.version).is_eq() => {
                Change::Reinstall
            }
            Some(record) => Change::Update {
                from: record.version.clone(),
            },
        };
        let foreign_data = self.has_foreign_data(staged, record, sources);
        let mut warnings = if manifest.entry.is_component() {
            vec![format!(
                "Portable WebAssembly component ({}). RustHost checks startup in an isolated instance during installation. Only approved host services and job files are available",
                rusthost_package::manifest::COMPONENT_INTERFACE
            )]
        } else {
            vec![
                "Plugins are native programs with the same privileges as the account running \
             RustHost. Each plugin runs during installation, even if you leave it disabled"
                    .to_owned(),
            ]
        };
        let unverified =
            candidate.publisher.is_none() && !candidate.source().is_some_and(SourceId::is_official);
        if unverified {
            warnings
                .push("Unsigned package. Checksums alone cannot verify the publisher".to_owned());
        }
        if foreign_data {
            warnings.push(self.reuse_warning(id, record, unverified));
        }
        warnings.extend(Self::application_impact(
            staged,
            application,
            entries,
            sources,
        ));
        let mut affected = affected_by(staged, plan, entries, sources)?;
        if let Change::Downgrade { from } = &change {
            warnings.extend(self.downgrade_warnings(&staged.package, from)?);
        } else if active.is_none() {
            affected.clear();
        }
        let approved = active.map_or_else(Default::default, |record| {
            record.approved.operations.clone()
        });
        let notes = match &candidate.origin {
            Origin::Catalogue(listing) if !listing.notes.is_empty() => {
                Some(plain_text(&listing.notes))
            }
            _ => None,
        };
        Ok(PlanItem {
            id: id.clone(),
            name: manifest.name.clone(),
            version: candidate.version.clone(),
            description: manifest.description.clone(),
            change,
            publisher: candidate.publisher.clone(),
            unverified,
            trust: trust_label(
                id,
                candidate.publisher.as_ref(),
                candidate.source(),
                sources,
            ),
            source: source_name(&candidate.origin).to_owned(),
            target: manifest.target.clone(),
            size: staged.package.size(),
            lifecycle: manifest.entry.lifecycle(),
            operations: manifest
                .operations
                .iter()
                .map(|operation| OperationView::new(operation, &approved))
                .collect(),
            host: manifest.host.clone(),
            withheld: manifest
                .host
                .iter()
                .filter(|need| {
                    !need.required
                        && active
                            .is_some_and(|record| !record.approved.host.contains(&need.capability))
                })
                .map(|need| need.capability)
                .collect(),
            calls: calls(&staged.package).into_iter().collect(),
            notes,
            warnings,
            rejected_settings: self
                .rejected_settings(&staged.package, active.is_some_and(|record| record.enabled))?,
            foreign_data,
            affected,
        })
    }

    /// A compatible replacement still drains the running plugin. Include
    /// applications that call it through another plugin.
    fn application_impact(
        staged: &Staged,
        application: &Result<Option<Approved>>,
        entries: &BTreeMap<PackageId, Entry>,
        sources: &Sources,
    ) -> Option<String> {
        let candidate = &staged.candidate;
        let problem =
            app_dependencies::impact(application, &staged.package.manifest, candidate, sources);
        let id = &candidate.id;
        if problem.is_some()
            || !entries
                .get(id)
                .is_some_and(|entry| entry.record.installed && entry.record.enabled)
        {
            return problem;
        }
        let approved = application.as_ref().ok()?.as_ref()?;
        let user = Host::reviewed_dependency(approved, id, &Self::dependent_plugins(id, entries))?;
        let effect = if user.required {
            "may return 503"
        } else {
            "may temporarily lose a feature"
        };
        Some(format!("{} {effect} while {id} is replaced", user.label()))
    }

    /// What an older version may do to the data of a newer one. `RustHost` knows
    /// the settings, but the state is the plugin's own.
    fn downgrade_warnings(&self, package: &PluginPackage, from: &Version) -> Result<Vec<String>> {
        let id = &package.manifest.id;
        let version = &package.manifest.version;
        let mut warnings = vec![format!(
            "Version {version} may fail to read or may damage state saved by {from}, including \
             keys and identity. RustHost cannot verify compatibility. Disable the plugin and \
             back up {} before downgrading",
            self.engine.store.state_dir(id).display()
        )];
        let settings = self.engine.store.settings(id)?.unwrap_or_default();
        let unused = settings.unused(package);
        if !unused.is_empty() {
            warnings.push(format!(
                "Version {version} keeps these settings but ignores them: {}",
                unused.join(", ")
            ));
        }
        Ok(warnings)
    }

    fn reuse_warning(&self, id: &PackageId, record: Option<&Record>, unverified: bool) -> String {
        if record.is_none() {
            let kept = self.engine.store.kept_data(id).join(", ");
            format!(
                "The owner of the saved data ({kept}) is unknown. An interrupted installation may have left it here. Reuse it only if you trust this package with it"
            )
        } else if unverified {
            "Another package used this ID. RustHost can’t verify that this unsigned \
             package and the saved data are from the same publisher"
                .to_owned()
        } else {
            "Another publisher’s plugin used this ID and left saved data".to_owned()
        }
    }

    /// Whether there are settings or state that this package has no claim to.
    ///
    /// An unsigned local file can only reclaim its own exact data.
    fn has_foreign_data(
        &self,
        staged: &Staged,
        record: Option<&Record>,
        sources: &Sources,
    ) -> bool {
        let new = staged.candidate.publisher.as_ref();
        let is_known = record.is_some_and(|record| match (&record.publisher, new) {
            (None, None) if record.source.is_none() && staged.candidate.source().is_none() => {
                record.digest == staged.package.digest()
            }
            _ => continues(record, &staged.candidate, sources),
        });
        !is_known && self.engine.store.has_kept_data(&staged.candidate.id)
    }

    /// Saved values that a new version does not accept.
    fn rejected_settings(&self, package: &PluginPackage, enabled: bool) -> Result<Vec<String>> {
        let id = &package.manifest.id;
        let settings = self.engine.store.settings(id)?.unwrap_or_default();
        let secrets = self.engine.store.secrets(id)?;
        Ok(settings
            .problems(package, &secrets)
            .into_iter()
            .filter(|problem| enabled || !problem.missing)
            .map(|problem| {
                if problem.missing {
                    format!("{} {}. Disable {id}, update it while disabled, configure the new setting, then enable it again", problem.key, problem.message)
                } else {
                    format!("{} {}", problem.key, problem.message)
                }
            })
            .collect())
    }

    fn keep(self: &Arc<Self>, prepared: Prepared, expiry: CancellationToken) {
        let deadline = prepared.created + MAX_AGE;
        let id = prepared.plan.id.clone();
        let evicted = {
            let mut waiting = lock(&self.prepared);
            let oldest = (waiting.len() >= MAX_PREPARED).then(|| waiting.remove(0));
            waiting.push(Arc::new(prepared));
            oldest
        };
        drop(evicted);
        // No strong reference to the manager or the files while waiting.
        let manager = Arc::downgrade(self);
        tokio::spawn(async move {
            tokio::select! {
                () = expiry.cancelled() => {}
                () = tokio::time::sleep_until(deadline) => {
                    if let Some(manager) = manager.upgrade() {
                        manager.discard(&id);
                    }
                }
            }
        });
    }

    fn remove_plan(&self, plan: &str) -> Option<Arc<Prepared>> {
        let mut waiting = lock(&self.prepared);
        let index = waiting
            .iter()
            .position(|prepared| prepared.plan.id == plan)?;
        Some(waiting.remove(index))
    }

    pub fn discard(&self, plan: &str) {
        drop(self.remove_plan(plan));
    }

    /// Keep unconfirmed plans available for another answer, without holding the
    /// registry lock across filesystem checks. A concurrent discard wins.
    async fn take(
        self: &Arc<Self>,
        request: &CommitRequest,
    ) -> Result<(Arc<Prepared>, Reservation<'_>)> {
        let expired = || {
            refuse(
                NOT_FOUND,
                "this installation review expired. Start a new review",
            )
        };
        let prepared = lock(&self.prepared)
            .iter()
            .find(|prepared| {
                prepared.plan.id == request.plan && prepared.created.elapsed() < MAX_AGE
            })
            .cloned()
            .ok_or_else(expired)?;
        let reserved = self.reserve(scope(&prepared.staged, &self.engine.entries()))?;
        let manager = Arc::clone(self);
        let answer = request.clone();
        blocking(move || manager.confirm(&prepared, &answer)).await?;
        let accepted = self
            .remove_plan(&request.plan)
            .filter(|plan| plan.created.elapsed() < MAX_AGE)
            .ok_or_else(expired)?;
        Ok((accepted, reserved))
    }

    fn confirm(&self, prepared: &Prepared, request: &CommitRequest) -> Result<()> {
        let mut plan = prepared.plan.clone();
        // Another installation or removal may have left data since.
        for (item, staged) in plan.items.iter_mut().zip(&prepared.staged) {
            let entry = self.engine.entry(&item.id);
            self.engine
                .store
                .check_record(&item.id, entry.as_ref().map(|entry| &entry.record))?;
            // Consent for a different item cannot cover data whose owner
            // changed after this preview.
            if !item.foreign_data
                && self.has_foreign_data(
                    staged,
                    entry.as_ref().map(|entry| &entry.record),
                    &self.sources(),
                )
            {
                return Err(refuse(
                    CONFLICT,
                    format!(
                        "The saved data for {} now requires reuse consent. Review the installation again",
                        item.id
                    ),
                ));
            }
            item.rejected_settings = self.rejected_settings(
                &staged.package,
                entry
                    .as_ref()
                    .is_some_and(|entry| entry.record.installed && entry.record.enabled),
            )?;
        }
        check_confirmation(&plan, request)
    }

    fn check_commit(&self, prepared: &Prepared) -> Result<()> {
        for staged in &prepared.staged {
            backup::check_change(&self.engine.environment.data_dir, &staged.candidate.id)?;
        }
        if prepared.application != self.app.approved_application() {
            return Err(refuse(
                CONFLICT,
                "the application changed during review. Review the plugin installation again",
            ));
        }
        if prepared.basis != basis(&prepared.staged, &self.engine.entries())? {
            return Err(refuse(
                CONFLICT,
                "the installed plugins changed during review. Review the installation again",
            ));
        }
        {
            let sources = self.sources().clone();
            verified_offers(&prepared.staged, &sources)?;
            check_changes(&prepared.transitions, &sources)?;
        }
        if let Some(key) = &prepared.trust_key {
            self.edit_sources(|sources| sources.trust(key.clone()))?;
        }
        for staged in &prepared.staged {
            self.recheck(&staged.candidate, &prepared.transitions)?;
        }
        Ok(())
    }

    /// Activate a prepared plan, dependencies first.
    pub async fn commit(
        self: &Arc<Self>,
        request: CommitRequest,
        phase: Phase,
    ) -> Result<Vec<InstallResult>> {
        let changes = self.changes.lock().await;
        let (prepared, _reserved) = self.take(&request).await?;
        let owner = Arc::clone(self);
        let checked = Arc::clone(&prepared);
        blocking(move || owner.check_commit(&checked)).await?;
        drop(changes);
        let mut results = Vec::new();
        let mut broken: Option<PackageId> = None;
        for staged in &prepared.staged {
            let candidate = &staged.candidate;
            let outcome = match &broken {
                Some(id) => Err(refuse(
                    DEPENDENCY,
                    format!("not installed because {id} failed"),
                )),
                None => {
                    self.activate(staged, &prepared.transitions, &request, &phase)
                        .await
                }
            };
            let mut result = InstallResult {
                id: candidate.id.clone(),
                version: candidate.version.clone(),
                enabled: false,
                note: None,
                error: None,
            };
            match outcome {
                Ok((enabled, note)) => {
                    result.enabled = enabled;
                    result.note = note;
                    if results.len() + 1 < prepared.staged.len() {
                        self.app.rebind_after_install().await;
                    }
                }
                Err(error) => {
                    log::warn!("Plugin {} was not installed: {}", result.id, error.message);
                    broken.get_or_insert_with(|| candidate.id.clone());
                    result.error = Some(error);
                }
            }
            results.push(result);
        }
        Ok(results)
    }

    fn check_offer(candidate: &Candidate, sources: &Sources) -> Result<()> {
        if let Some(source) = candidate.source() {
            let offer = sources.offer(&source.name)?;
            if !candidates(&[offer]).contains(candidate) {
                return Err(changed_catalogue());
            }
        }
        Ok(())
    }

    /// Whether the operator's trust still covers a package that was checked when
    /// the installation was prepared.
    fn recheck(&self, candidate: &Candidate, transitions: &[PublisherChange]) -> Result<()> {
        let previous = self.engine.entry(&candidate.id);
        self.trusted(
            candidate,
            previous.as_ref().map(|entry| &entry.record),
            transitions,
        )
        .map(drop)
    }

    fn trusted(
        &self,
        candidate: &Candidate,
        previous: Option<&Record>,
        transitions: &[PublisherChange],
    ) -> Result<MutexGuard<'_, ()>> {
        let publication = lock(&self.source_changes);
        let sources = self.sources().clone();
        check_trust(candidate, previous, transitions, &sources)?;
        Ok(publication)
    }

    /// Returns whether the plugin is enabled, and why not if it should be.
    async fn activate(
        self: &Arc<Self>,
        staged: &Staged,
        transitions: &Arc<[PublisherChange]>,
        request: &CommitRequest,
        phase: &Phase,
    ) -> Result<(bool, Option<String>)> {
        let id = &staged.candidate.id;
        let old = self.engine.entry(id);
        let active = old.as_ref().filter(|entry| entry.record.installed);
        let approval = Arc::new(SpawnApproval {
            manager: Arc::clone(self),
            candidate: staged.candidate.clone(),
            previous: old.as_ref().map(|entry| entry.record.clone()),
            transitions: Arc::clone(transitions),
        });
        let initial = Arc::clone(&approval);
        let (is_downgrade, had_package) = blocking(move || initial.before_replacement()).await?;
        // Another version may have been here since the plan was made.
        if is_downgrade && !request.accept.contains(&Consent::Downgrade) {
            return Err(unconfirmed_downgrade(id, &staged.candidate.version));
        }
        phase(
            format!("Installing {id} {}", staged.candidate.version),
            None,
        );
        if let Some(plugin) = active.and_then(|entry| entry.plugin.as_ref().ok()) {
            phase(
                format!(
                    "Draining {id} before replacement. Dependent capabilities are temporarily unavailable"
                ),
                None,
            );
            self.engine.stop(plugin).await;
        }
        let mut record = staged.record(request, active);
        // A repair runs the candidate too. The same package can still write
        // to its private state before failing its greeting or health check.
        let previous = old.as_ref().map(|entry| &entry.record);
        let is_new = match self.put_in_place(staged, previous, &record).await {
            Ok(created) => created && old.is_none(),
            Err(error) => {
                return Err(self.restore(id, old, None, false, error, phase).await);
            }
        };
        let started = self
            .try_new_version(&record, phase, Arc::clone(&approval))
            .await;
        let (plugin, service, note) = match started {
            Ok(started) => started,
            Err(error) => {
                return Err(self
                    .restore(id, old, Some(had_package), is_new, error, phase)
                    .await);
            }
        };
        // A blocked new installation is saved disabled. Never replace an
        // enabled installation with a candidate that cannot run.
        record.enabled &= note.is_none();
        let checked = Self::save_activation(approval, &record, &plugin, service, !is_new).await;
        if !matches!(checked, Ok(Ok(()))) {
            plugin.stop_processes(PROBE_STOP).await;
        }
        match checked {
            Err(error) => {
                return Err(self
                    .restore(id, old, Some(had_package), is_new, error, phase)
                    .await);
            }
            Ok(Err(problem)) => {
                self.engine.set_entry(Entry {
                    record,
                    plugin: Err(problem.clone()),
                    inactive: Some(Inactive::Needs(staged.candidate.needs.clone().into())),
                });
                return Err(problem);
            }
            Ok(Ok(())) => {}
        }
        let enabled = record.enabled;
        if enabled {
            self.engine.start(&plugin);
        }
        phase(format!("Activated {id} {}", record.version), Some(1.0));
        if !is_new || had_package {
            self.finish_swap(record, active, had_package).await;
        }
        Ok((enabled, note))
    }

    async fn finish_swap(&self, record: Record, active: Option<&Entry>, had_package: bool) {
        let replaced = active.map(|entry| entry.record.digest.clone());
        let engine = Arc::clone(&self.engine);
        let finished = blocking(move || {
            engine.store.settle_state(&record)?;
            if had_package {
                let worked =
                    |digest: &str| digest != record.digest && replaced.as_deref() == Some(digest);
                engine.store.finish_swap(&record.id, worked);
            }
            Ok(())
        });
        // It is complete already; the next change or start cleans up.
        if let Err(error) = finished.await {
            log::error!("{}", error.message);
        }
    }

    /// Exchange the files. On failure, the old ones are in place again.
    async fn put_in_place(
        &self,
        staged: &Staged,
        old: Option<&Record>,
        record: &Record,
    ) -> Result<bool> {
        let (engine, id) = (Arc::clone(&self.engine), staged.candidate.id.clone());
        let (old, record) = (old.cloned(), record.clone());
        let folder = staged.folder.clone();
        blocking(move || {
            engine.store.check_record(&id, old.as_ref())?;
            if let Some(old) = &old {
                engine.store.settle_state(old)?;
            } else {
                engine.store.recover_pending(&id, None)?;
            }
            let created = engine.store.prepare_folder(&id)?;
            if let Err(error) = engine
                .store
                .swap_in(&record, old.as_ref(), &folder, !created)
            {
                if created && old.is_none() {
                    engine.store.discard_empty_install(&id)?;
                }
                return Err(error);
            }
            Ok(created)
        })
        .await
    }

    /// Try the new code against a private copy of the old state. A failed
    /// greeting, settings check or health probe leaves the record unchanged.
    async fn try_new_version(
        self: &Arc<Self>,
        record: &Record,
        phase: &Phase,
        approval: Arc<SpawnApproval>,
    ) -> Result<(Arc<Plugin>, Option<Arc<Process>>, Option<String>)> {
        let (engine, saved) = (Arc::clone(&self.engine), record.clone());
        phase(
            format!(
                "Staging {} {} and its private state",
                record.id, record.version
            ),
            None,
        );
        let plugin = blocking(move || engine.activate(saved).plugin).await?;
        let note = match self.engine.check_ready(&plugin) {
            Err(error) if record.enabled => {
                if self
                    .engine
                    .entry(&record.id)
                    .is_some_and(|entry| entry.record.installed)
                {
                    return Err(error);
                }
                Some(error.message)
            }
            _ => None,
        };
        phase(
            format!(
                "Starting {} {} and checking health",
                record.id, record.version
            ),
            None,
        );
        let service = self
            .engine
            .probe(
                &plugin,
                record.enabled && note.is_none(),
                false,
                phase,
                Some(approval),
            )
            .await?;
        Ok((plugin, service, note))
    }

    /// Keep the runtime free to receive failures while syncing the staged
    /// record, even when there is only one async worker.
    /// An outer error permits swapping the package and state back. An
    /// inner error means the record is uncertain. Keep both generations.
    async fn save_activation(
        approval: Arc<SpawnApproval>,
        record: &Record,
        plugin: &Arc<Plugin>,
        service: Option<Arc<Process>>,
        has_swap: bool,
    ) -> Result<Result<()>> {
        let record = record.clone();
        let plugin = Arc::clone(plugin);
        blocking(move || {
            let manager = &approval.manager;
            let previous = &approval.previous;
            let store = &manager.engine.store;
            if store.settings(&plugin.id)?.is_none() {
                let file = SettingsFile::default()
                    .render(&plugin.package)
                    .map_err(|problem| refuse(SETTINGS_INVALID, problem))?;
                store.save_settings(&plugin.id, &file)?;
            }
            store.check_record(&plugin.id, previous.as_ref())?;
            plugin.generation.check_installed()?;
            // Keep the very same trust decisions locked through each handoff.
            // A revocation can arrive during either sync, even without callers.
            let write = store.save_record_if(&record, || {
                store.check_record(&plugin.id, previous.as_ref())?;
                Ok((
                    approval.check()?,
                    plugin.begin_publication(service.as_deref())?,
                ))
            });
            let saved = write.is_ok();
            let published = write.and_then(|()| {
                store.check_record(&plugin.id, Some(&record))?;
                let _sources = approval.check()?;
                manager
                    .engine
                    .publish(record.clone(), &plugin, service, has_swap)
            });
            let Err(error) = published else {
                return Ok(Ok(()));
            };
            // Undo the record before waiting for shutdown. Until it is
            // restored, crash recovery would accept the rejected version.
            let restored = if saved {
                store.undo_activation(&record, previous.as_ref())
            } else {
                store.check_record(&record.id, previous.as_ref())
            };
            match restored {
                Ok(()) => Err(error),
                Err(problem) => Ok(Err(refuse(
                    code::UNAVAILABLE,
                    format!(
                        "{}. The installation record is uncertain: {}. Restart to recover",
                        error.message, problem.message
                    ),
                ))),
            }
        })
        .await
    }

    async fn restore(
        &self,
        id: &PackageId,
        old: Option<Entry>,
        swap: Option<bool>,
        is_new: bool,
        mut error: CallError,
        phase: &Phase,
    ) -> CallError {
        phase(format!("Rolling back {id}"), None);
        let (engine, target) = (Arc::clone(&self.engine), id.clone());
        let restored = async {
            blocking(move || {
                if let Some(had_package) = swap {
                    engine.store.swap_back(&target, had_package)?;
                }
                if is_new {
                    engine.store.discard_empty_install(&target)?;
                }
                Ok(())
            })
            .await?;
            if let Some(entry) = &old
                && entry.record.installed
            {
                if entry.plugin.is_err() {
                    return Ok(format!(
                        "Restored the previous files. {id} is still unavailable"
                    ));
                }
                self.resume_plugin(entry.record.clone(), phase).await?;
                return Ok(format!("Recovered {} {}", id, entry.record.version));
            }
            Ok("No new plugin was activated".to_owned())
        }
        .await;
        let outcome = restored.unwrap_or_else(|problem: CallError| {
            if let Some(mut entry) = old {
                entry.fail(problem.clone());
                self.engine.set_entry(entry);
            }
            format!("Rollback failed. {id} is unavailable: {}", problem.message)
        });
        error.message = format!("{}. {outcome}", error.message);
        error
    }
}

/// Only a direct, source-scoped key change can keep an existing grant
/// valid across publishers. Keep that exact decision for the whole plan.
struct PublisherChange {
    from: PublisherKey,
    to: PublisherKey,
    source: Option<SourceId>,
}

fn reviewed_changes(
    staged: &[Staged],
    entries: &BTreeMap<PackageId, Entry>,
    application: &Result<Option<Approved>>,
    sources: &Sources,
    store: &Store,
) -> Result<Arc<[PublisherChange]>> {
    let mut changes = Vec::new();
    // A removed plugin has no callers but its saved data still has an
    // owner. Keep the exact approval that made reuse consent unnecessary.
    for item in staged {
        let candidate = &item.candidate;
        if let Some(old) = entries.get(&candidate.id).map(|entry| &entry.record)
            && !old.installed
            && let (Some(from), Some(to)) = (&old.publisher, &candidate.publisher)
            && from != to
            && continues(old, candidate, sources)
            && store.has_kept_data(&candidate.id)
        {
            changes.push(PublisherChange {
                from: from.clone(),
                to: to.clone(),
                source: old.source.as_ref().or_else(|| candidate.source()).cloned(),
            });
        }
    }
    let mut remember =
        |grant: &PluginGrant, publisher: Option<&PublisherKey>, source: Option<&SourceId>| {
            if let (Some(from), Some(to)) = (grant.publisher(), publisher)
                && from != to
                && grant.permits(publisher, source, sources)
            {
                changes.push(PublisherChange {
                    from: from.clone(),
                    to: to.clone(),
                    source: source.cloned(),
                });
            }
        };
    let app = application.as_ref().ok().and_then(Option::as_ref);
    let callers = entries
        .values()
        .filter(|entry| entry.record.installed)
        .map(|entry| &entry.record.approved.calls)
        .chain(staged.iter().map(|item| &item.grants))
        .chain(app.map(|app| &app.plugins));
    for calls in callers {
        for (id, grant) in calls {
            if let Some(provider) = staged.iter().find(|item| item.candidate.id == *id) {
                remember(
                    grant,
                    provider.candidate.publisher.as_ref(),
                    provider.candidate.source(),
                );
            }
        }
    }
    // A caller also relies on the required chain below its installed
    // providers. Each staged provider already has its own root in this walk.
    let mut pending: Vec<_> = staged
        .iter()
        .map(|item| (item.candidate.needs.as_slice(), &item.grants, true))
        .collect();
    let mut visited = BTreeSet::new();
    while let Some((needs, calls, direct)) = pending.pop() {
        for need in needs.iter().filter(|need| direct || need.required) {
            let id = &need.id;
            if staged.iter().any(|item| item.candidate.id == *id) {
                continue;
            }
            let Some(entry) = entries.get(id).filter(|entry| entry.record.installed) else {
                continue;
            };
            if let Some(grant) = calls.get(id) {
                if need.required
                    && !grant.permits(
                        entry.record.publisher.as_ref(),
                        entry.record.source.as_ref(),
                        sources,
                    )
                {
                    return Err(refuse(
                        NOT_TRUSTED,
                        format!(
                            "The required publisher or source of {id} is no longer approved. Review its caller again"
                        ),
                    ));
                }
                remember(
                    grant,
                    entry.record.publisher.as_ref(),
                    entry.record.source.as_ref(),
                );
            }
            if need.required
                && visited.insert(id)
                && let Some(children) = entry.needs()
            {
                pending.push((children, &entry.record.approved.calls, false));
            }
        }
    }
    Ok(changes.into())
}

fn check_trust(
    candidate: &Candidate,
    previous: Option<&Record>,
    changes: &[PublisherChange],
    sources: &Sources,
) -> Result<()> {
    Manager::check_offer(candidate, sources)?;
    if let Some(key) = &candidate.publisher {
        sources.recheck_signer(&candidate.id, key, candidate.source())?;
    } else if candidate.source().is_none() {
        sources.check_current()?;
    }
    if let Some(record) = previous {
        check_replacement(candidate, record, sources)?;
    }
    check_changes(changes, sources)
}

fn check_changes(changes: &[PublisherChange], sources: &Sources) -> Result<()> {
    for change in changes {
        // A catalogue grant could only pass permits for this same source.
        if !sources.is_successor(None, change.source.as_ref(), &change.from, &change.to) {
            return Err(refuse(
                NOT_TRUSTED,
                "A required publisher change is no longer approved. Review the installation again",
            ));
        }
    }
    Ok(())
}

/// Check required calls against the actual replacement, including callers
/// that would remain active if a later step of the plan fails.
///
/// Installed versions count even if `plan` replaces them: they stay if that fails.
///
/// # Errors
/// Fails if a required operation would become unavailable.
fn affected_by(
    staged: &Staged,
    plan: &[Staged],
    entries: &BTreeMap<PackageId, Entry>,
    sources: &Sources,
) -> Result<Vec<AffectedPlugin>> {
    let (id, manifest) = (&staged.candidate.id, &staged.package.manifest);
    let planned = plan.iter().map(|other| {
        let user = &other.package.manifest;
        (
            true,
            true,
            &user.id,
            &user.version,
            user.plugins.as_slice(),
            &other.grants,
        )
    });
    let installed = entries
        .values()
        .filter(|entry| entry.record.installed)
        .map(|entry| {
            let record = &entry.record;
            let stays = !plan.iter().any(|other| other.candidate.id == record.id);
            (
                stays,
                record.enabled,
                &record.id,
                &record.version,
                entry.needs().unwrap_or_default(),
                &record.approved.calls,
            )
        });
    let mut affected = Vec::new();
    for (stays, enabled, caller, version, needs, grants) in planned.chain(installed) {
        let need = needs.iter().find(|need| need.id == *id);
        let grant = grants.get(id);
        // A damaged caller can be in the same batch. Its old grant still
        // has to work if only the provider's replacement succeeds.
        let (required, requirement) = if let Some(need) = need {
            (need.required, &need.version)
        } else if let Some(grant) = grant {
            (true, &grant.version)
        } else {
            continue;
        };
        let fits = grant.is_some_and(|grant| {
            grant
                .check_target(
                    manifest,
                    (
                        staged.candidate.publisher.as_ref(),
                        staged.candidate.source(),
                    ),
                    sources,
                    CallerKind::Plugin,
                    |_| true,
                )
                .is_ok()
        });
        if required && !fits {
            let operations: Vec<_> = need.map_or_else(
                || {
                    grant
                        .into_iter()
                        .flat_map(|grant| &grant.operations)
                        .map(ToString::to_string)
                        .collect()
                },
                |need| need.operations.iter().map(ToString::to_string).collect(),
            );
            return Err(refuse(
                DEPENDENCY,
                format!(
                    "{} {} needs {id} {} with {}, which {} does not have; remove it first, \
                     its settings and state are kept",
                    caller,
                    version,
                    requirement,
                    operations.join(", "),
                    manifest.version
                ),
            ));
        }
        if stays && grant.is_some() {
            affected.push(AffectedPlugin {
                id: caller.clone(),
                requirement: requirement.to_string(),
                required,
                enabled,
                fits,
            });
        }
    }
    Ok(affected)
}

impl Staged {
    fn record(&self, request: &CommitRequest, active: Option<&Entry>) -> Record {
        Record {
            id: self.candidate.id.clone(),
            version: self.candidate.version.clone(),
            digest: self.package.digest(),
            publisher: self.candidate.publisher.clone(),
            source: self.candidate.source().cloned(),
            installed: true,
            enabled: active.map_or(request.enable, |entry| entry.record.enabled),
            monitor: active.is_some_and(|entry| entry.record.monitor),
            approved: approvals(self, request),
        }
    }
}

/// Everything in the manifest, except what the operator withheld.
fn approvals(staged: &Staged, request: &CommitRequest) -> Approvals {
    let manifest = &staged.package.manifest;
    let operations = manifest.operations.iter();
    let host = manifest.host.iter().map(|host| host.capability);
    Approvals {
        operations: operations.map(|operation| operation.id.clone()).collect(),
        host: host
            .filter(|capability| !request.without.contains(capability))
            .collect(),
        calls: staged.grants.clone(),
    }
}

/// Freeze the effective publisher and source seen at review. Dependencies
/// that are part of this plan have already been staged in dependency order.
fn reviewed_calls(
    caller: &Candidate,
    staged: &[Staged],
    entries: &BTreeMap<PackageId, Entry>,
    sources: &Sources,
) -> BTreeMap<PackageId, PluginGrant> {
    caller
        .needs
        .iter()
        .filter_map(|need| {
            let actual = staged
                .iter()
                .map(|item| &item.candidate)
                .find(|item| item.id == need.id)
                .map(|item| (item.publisher.as_ref(), item.source()))
                .or_else(|| {
                    let record = &entries.get(&need.id)?.record;
                    record
                        .installed
                        .then_some((record.publisher.as_ref(), record.source.as_ref()))
                });
            // A missing dependency cannot choose its own signer for an unsigned caller.
            if need.publisher.is_none() && caller.source().is_some_and(SourceId::is_official) {
                return Some((
                    need.id.clone(),
                    PluginGrant::new(need, None, caller.source().cloned()),
                ));
            }
            let declared = need.publisher.as_ref().or(caller.publisher.as_ref());
            if declared.is_none() && actual.is_none() {
                return None;
            }
            let publisher = declared.or_else(|| actual?.0);
            let same = |other| match (publisher, other) {
                (Some(old), (Some(new), source)) => {
                    sources.is_successor(caller.source(), source, old, new)
                }
                (None, (None, _)) => true,
                _ => false,
            };
            let source = match actual {
                Some(info) if same(info) => info.1,
                _ if publisher == caller.publisher.as_ref() => caller.source(),
                _ => None,
            };
            Some((
                need.id.clone(),
                PluginGrant::new(need, publisher.cloned(), source.cloned()),
            ))
        })
        .collect()
}

/// Operations of other plugins that a package declares.
fn calls(package: &PluginPackage) -> BTreeSet<OperationId> {
    package
        .manifest
        .plugins
        .iter()
        .flat_map(|need| need.operations.iter().cloned())
        .collect()
}

fn unconfirmed_downgrade(id: &PackageId, version: &Version) -> CallError {
    refuse(
        CONFLICT,
        format!(
            "{id} {version} is older than the installed version or the one that saved this data. \
             Confirm the downgrade"
        ),
    )
}

fn check_confirmation(plan: &Plan, request: &CommitRequest) -> Result<()> {
    for item in &plan.items {
        let id = &item.id;
        let open = item.consents().into_iter();
        let open: BTreeSet<Consent> = open.filter(|need| !request.accept.contains(need)).collect();
        let needs = |consent| open.contains(&consent);
        let explain = |what: &str| Err(refuse(NOT_TRUSTED, format!("{id}: {what}")));
        if needs(Consent::Unverified) {
            return explain(
                "this package is unsigned. Confirm that you trust it before installing",
            );
        }
        if needs(Consent::ReuseData) {
            return explain(
                "RustHost cannot verify that the saved data belongs to this package. Confirm \
                 that it may reuse the saved settings, secrets and state",
            );
        }
        if needs(Consent::Downgrade) {
            return Err(unconfirmed_downgrade(id, &item.version));
        }
        if !item.rejected_settings.is_empty() {
            return Err(refuse(
                SETTINGS_INVALID,
                format!(
                    "{id} {} does not accept these settings; change or reset them first: {}",
                    item.version,
                    item.rejected_settings.join("; ")
                ),
            ));
        }
        for host in &item.host {
            if host.required && request.without.contains(&host.capability) {
                return Err(refuse(
                    CONFLICT,
                    format!("{id} cannot work without {}", host.capability),
                ));
            }
        }
    }
    Ok(())
}
