//! Installing and updating, in two steps.
//!
//! `prepare` obtains, checks and unpacks every package and describes them.
//! Nothing from them runs and nothing installed changes. `commit` activates
//! them one by one, and puts the previous version back if one does not start.

use std::{
    collections::{BTreeMap, BTreeSet},
    fs, io,
    path::{Path, PathBuf},
    sync::Arc,
    time::{Duration, Instant},
};

use rusthost_package::{
    catalogue::{Artifact, Entry as CatalogueEntry, Release},
    container::sums::Hashing,
    id::PackageId,
    manifest::{HostCapability, PluginDependency},
    plugin::{EXTENSION, PluginPackage},
    signature::PublisherKey,
    units::format_size,
};
use rusthost_plugin::protocol::PROTOCOL;
use serde::{Deserialize, Serialize};
use tokio::task::spawn_blocking;
use tokio_util::sync::CancellationToken;

use super::{
    endpoint::random_name,
    engine::Entry,
    failure::{
        CONFLICT, CallError, NOT_FOUND, NOT_TRUSTED, PACKAGE_INVALID, Result, SETTINGS_INVALID,
        code, failed, invalid_package, refuse,
    },
    manage::Manager,
    platform,
    plugin::{Plugin, lock},
    resolve::{Candidate, Listing, Origin, Present, Situation, resolve},
    sources::{Offer, Sources},
    store::{Approvals, Record, remove_dir},
    views::{
        Change, DependencyView, InstallResult, OperationView, Plan, PlanItem, plain_text,
        trust_label,
    },
};
use crate::storage::{files, layout, private_dir::restrict_to_owner};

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
    /// The newest version from a catalogue.
    Plugin {
        id: PackageId,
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

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CommitRequest {
    pub plan: String,
    /// Enable plugins that were not installed before.
    pub enable: bool,
    /// Optional host services to withhold.
    #[serde(default)]
    pub without: BTreeSet<HostCapability>,
    /// Accept packages that nobody signed.
    #[serde(default)]
    pub trust_unverified: bool,
    /// Reuse settings and state that another publisher's plugin may have left.
    #[serde(default)]
    pub reuse_data: bool,
}

/// What to install, in the order of activation.
struct Choice {
    candidates: Vec<Candidate>,
    /// The opened local packages.
    files: BTreeMap<PackageId, PluginPackage>,
    offers: Vec<Candidate>,
}

/// A checked package that is unpacked next to the installed ones.
pub struct Staged {
    candidate: Candidate,
    package: PluginPackage,
    folder: PathBuf,
}

/// Deleted when dropped.
struct StagingFolder(PathBuf);

impl StagingFolder {
    fn create(path: PathBuf) -> io::Result<Self> {
        files::create_dir_all(&path)?;
        let folder = Self(path);
        restrict_to_owner(&folder.0)?;
        Ok(folder)
    }
}

impl Drop for StagingFolder {
    fn drop(&mut self) {
        if let Err(error) = remove_dir(&self.0) {
            log::warn!("A temporary plugin folder could not be deleted: {error}");
        }
    }
}

/// A plan that waits for the operator.
pub struct Prepared {
    created: Instant,
    plan: Plan,
    staged: Vec<Staged>,
    /// The installed packages it was made for.
    basis: BTreeMap<PackageId, String>,
    /// Trusted from now on, once this is confirmed.
    trust_key: Option<PublisherKey>,
    _folder: StagingFolder,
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
        Some(key) if sources.is_revoked(key) => Err(refuse(
            NOT_TRUSTED,
            format!("{id} is signed by a revoked key: {key}"),
        )),
        Some(key) => Ok(Some(key.clone())),
        None if known.is_empty() => Err(refuse(
            NOT_TRUSTED,
            format!(
                "{id} is signed by an unknown publisher with key ID {}. If you trust them, get \
                 their full public key from them and name it when you install",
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
fn compatible(entry: &CatalogueEntry) -> impl Iterator<Item = (&Release, &Artifact)> {
    let targets = platform::targets();
    entry.releases.iter().filter_map(move |release| {
        let artifact = targets.iter().find_map(|target| {
            release.artifacts.iter().find(|artifact| {
                artifact.target == *target && platform::problem(target, &release.protocol).is_none()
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
                    publisher: Some(offer.key.clone()),
                    needs: release.plugins.clone(),
                    origin: Origin::Catalogue(Listing {
                        source: offer.source.clone(),
                        url: artifact.url.clone(),
                        sha256: artifact.sha256.clone(),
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
            let needs = entry.plugin.as_ref().map_or_else(
                |_| Vec::new(),
                |plugin| plugin.package.manifest.plugins.clone(),
            );
            let present = Present {
                version: entry.record.version.clone(),
                publisher: entry.record.publisher.clone(),
                needs,
            };
            (entry.record.id.clone(), present)
        })
        .collect()
}

/// The newest version a catalogue has for a plugin. An installed plugin only
/// gets newer versions of its own publisher.
pub fn newest<'a>(
    id: &PackageId,
    source: Option<&str>,
    present: Option<&Present>,
    offers: &'a [Candidate],
    sources: &Sources,
) -> Result<Option<&'a Candidate>> {
    let from_source = |candidate: &&Candidate| match &candidate.origin {
        Origin::Catalogue(listing) => source.is_none_or(|wanted| wanted == listing.source),
        Origin::File => false,
    };
    let matching: Vec<&Candidate> = offers
        .iter()
        .filter(|candidate| candidate.id == *id && candidate.version.pre.is_empty())
        .filter(from_source)
        .filter(|candidate| {
            present.is_none_or(|present| {
                candidate.version > present.version
                    && same_publisher(
                        present.publisher.as_ref(),
                        candidate.publisher.as_ref(),
                        sources,
                    )
            })
        })
        .collect();
    let publishers: BTreeSet<&PublisherKey> = matching
        .iter()
        .filter_map(|candidate| candidate.publisher.as_ref())
        .collect();
    if present.is_none() && publishers.len() > 1 {
        return Err(refuse(
            CONFLICT,
            format!("several publishers offer {id}; choose one source"),
        ));
    }
    Ok(matching
        .into_iter()
        .max_by(|left, right| left.version.cmp(&right.version)))
}

fn same_publisher(
    old: Option<&PublisherKey>,
    new: Option<&PublisherKey>,
    sources: &Sources,
) -> bool {
    match (old, new) {
        (None, None) => true,
        (Some(old), Some(new)) => old == new || sources.is_successor(old, new),
        _ => false,
    }
}

/// Why no catalogue has a version of `id` to install.
fn not_offered(
    id: &PackageId,
    present: Option<&Present>,
    offers: &[Offer],
    refreshed: bool,
) -> CallError {
    let is_listed = offers
        .iter()
        .any(|offer| offer.catalogue.plugins.iter().any(|entry| entry.id == *id));
    let reason = match present {
        Some(present) => format!(
            "{id} {} is the newest version known from its publisher",
            present.version
        ),
        None if is_listed => format!(
            "no stable version of {id} is offered for this computer ({}, plugin protocol {PROTOCOL})",
            platform::main_target()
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

/// Whether `candidate` may replace what is installed.
fn check_replacement(candidate: &Candidate, entry: &Entry, sources: &Sources) -> Result<()> {
    let (id, record) = (&candidate.id, &entry.record);
    if !record.installed {
        return Ok(());
    }
    if !same_publisher(
        record.publisher.as_ref(),
        candidate.publisher.as_ref(),
        sources,
    ) {
        return Err(refuse(
            NOT_TRUSTED,
            format!(
                "{id} is installed from another publisher and is not replaced. Remove it first \
                 if you want this one; its settings and state are kept"
            ),
        ));
    }
    if candidate.version < record.version {
        return Err(refuse(
            CONFLICT,
            format!(
                "{id} {} is installed, which is newer than {}",
                record.version, candidate.version
            ),
        ));
    }
    Ok(())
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

fn digests(entries: &BTreeMap<PackageId, Entry>) -> BTreeMap<PackageId, String> {
    entries
        .values()
        .filter(|entry| entry.record.installed)
        .map(|entry| (entry.record.id.clone(), entry.record.digest.clone()))
        .collect()
}

/// Compare a downloaded package with its catalogue entry.
fn check_download(package: &PluginPackage, candidate: &Candidate) -> Result<()> {
    let Origin::Catalogue(listing) = &candidate.origin else {
        return Ok(());
    };
    let manifest = &package.manifest;
    let is_same = (&manifest.id, &manifest.version) == (&candidate.id, &candidate.version);
    let asks_same = (&manifest.host, &manifest.plugins) == (&listing.host, &candidate.needs);
    if !is_same || !asks_same {
        return Err(refuse(
            PACKAGE_INVALID,
            format!(
                "{} is not what the catalogue of {} describes",
                candidate.id, listing.source
            ),
        ));
    }
    let signed = candidate
        .publisher
        .as_ref()
        .is_some_and(|key| package.verify_signature(key).is_ok());
    if signed {
        Ok(())
    } else {
        Err(refuse(
            NOT_TRUSTED,
            format!(
                "{} is not signed with the key of the source {}",
                candidate.id, listing.source
            ),
        ))
    }
}

fn source_name(origin: &Origin) -> &str {
    match origin {
        Origin::File => LOCAL_FILE,
        Origin::Catalogue(listing) => &listing.source,
    }
}

/// What `needs` ask for, and where each stands.
pub fn dependency_views<'a>(
    needs: impl Iterator<Item = (&'a PackageId, &'a PluginDependency)>,
    entries: &BTreeMap<PackageId, Entry>,
    planned: &[&Candidate],
    offers: &[Candidate],
) -> Vec<DependencyView> {
    needs
        .map(|(by, need)| {
            let mut view = DependencyView {
                id: need.id.clone(),
                by: by.clone(),
                requirement: need.version.to_string(),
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
                .filter(|offer| offer.id == need.id && need.version.matches(&offer.version))
                .max_by(|left, right| left.version.cmp(&right.version));
            if let Some(planned) = planned.iter().find(|planned| planned.id == need.id) {
                from(&mut view, "will be installed", planned);
            } else if let Some(entry) = present {
                let record = &entry.record;
                let state = match (need.version.matches(&record.version), record.enabled) {
                    (false, _) => "installed, but the version does not fit",
                    (true, true) => "installed",
                    (true, false) => "installed, but disabled",
                };
                state.clone_into(&mut view.state);
                view.version = Some(record.version.clone());
                view.source.clone_from(&record.source);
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
        self.discard_old();
        if request.refresh {
            self.refresh(&request.wanted, &phase, cancel).await?;
        }
        phase("Checking packages".to_owned(), None);
        let trust_key = request.trust_key.clone();
        let manager = Arc::clone(self);
        let Choice {
            candidates,
            mut files,
            offers,
        } = blocking(move || manager.choose(&request)).await?;
        let plan_id = random_name(6).map_err(failed("The installation could not be prepared"))?;
        let folder = layout::plugin_cache(&self.engine.environment.data_dir)
            .join("staging")
            .join(&plan_id);
        let staging = StagingFolder::create(folder)
            .map_err(failed("The installation could not be prepared"))?;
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
            let checked = blocking(move || {
                let package = match opened {
                    Some(package) => package,
                    None => PluginPackage::open(&download, &limits).map_err(invalid_package)?,
                };
                check_download(&package, &candidate)?;
                package.unpack(&folder).map_err(invalid_package)?;
                Ok(Staged {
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
        let entries = self.engine.entries();
        let planned: Vec<&Candidate> = staged.iter().map(|staged| &staged.candidate).collect();
        let needs = staged.iter().flat_map(|staged| {
            let needs = staged.package.manifest.plugins.iter();
            needs.map(|need| (&staged.candidate.id, need))
        });
        let plan = Plan {
            id: plan_id,
            dependencies: dependency_views(needs, &entries, &planned, &offers),
            items: staged
                .iter()
                .map(|staged| self.describe(staged, entries.get(&staged.candidate.id)))
                .collect::<Result<_>>()?,
        };
        let is_used = |key: &PublisherKey| {
            staged
                .iter()
                .any(|staged| staged.candidate.publisher.as_ref() == Some(key))
        };
        self.keep(Prepared {
            created: Instant::now(),
            plan: plan.clone(),
            trust_key: trust_key.filter(is_used),
            staged,
            basis: digests(&entries),
            _folder: staging,
        });
        Ok(plan)
    }

    /// Open the local files and find out what else is needed.
    fn choose(&self, request: &PrepareRequest) -> Result<Choice> {
        let entries = self.engine.entries();
        let present = installed(&entries);
        let sources = self.sources().clone();
        let offers = candidates(&sources.offers());
        let mut goals = BTreeMap::new();
        let mut files = BTreeMap::new();
        for wanted in &request.wanted {
            let candidate = match wanted {
                Wanted::File(path) => {
                    let package = PluginPackage::open(path, self.engine.store.limits())
                        .map_err(invalid_package)?;
                    let manifest = &package.manifest;
                    if let Some(problem) = platform::problem(&manifest.target, &manifest.protocol) {
                        return Err(refuse(
                            code::INCOMPATIBLE,
                            format!("{} cannot be used: {problem}", manifest.id),
                        ));
                    }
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
                Wanted::Plugin { id, source } => {
                    let current = present.get(id);
                    let found = newest(id, source.as_deref(), current, &offers, &sources)?;
                    found.cloned().ok_or_else(|| {
                        not_offered(id, current, &sources.offers(), request.refresh)
                    })?
                }
            };
            if let Some(entry) = entries.get(&candidate.id) {
                check_replacement(&candidate, entry, &sources)?;
                let same = files
                    .get(&candidate.id)
                    .is_some_and(|package| package.digest() == entry.record.digest);
                if same && entry.record.installed && entry.plugin.is_ok() {
                    return Err(refuse(
                        CONFLICT,
                        format!(
                            "{} {} is installed already",
                            candidate.id, candidate.version
                        ),
                    ));
                }
            }
            let id = candidate.id.clone();
            if goals.insert(id.clone(), candidate).is_some() {
                return Err(refuse(CONFLICT, format!("{id} was named twice")));
            }
        }
        let situation = Situation {
            installed: present,
            offers,
            is_successor: &|old, new| sources.is_successor(old, new),
            target: &platform::main_target(),
        };
        let candidates = resolve(goals.into_values().collect(), &request.with, &situation)
            .map_err(|problems| refuse(super::failure::DEPENDENCY, problems.join("\n")))?;
        Ok(Choice {
            candidates,
            files,
            offers: situation.offers,
        })
    }

    async fn download(&self, candidate: &Candidate, path: &Path, phase: &Phase) -> Result<()> {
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
            .await?;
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

    fn describe(&self, staged: &Staged, entry: Option<&Entry>) -> Result<PlanItem> {
        let (candidate, manifest) = (&staged.candidate, &staged.package.manifest);
        let id = &candidate.id;
        let record = entry.map(|entry| &entry.record);
        let active = record.filter(|record| record.installed);
        let change = match active {
            None => Change::Install,
            Some(record) if record.version == candidate.version => Change::Reinstall,
            Some(record) => Change::Update {
                from: record.version.clone(),
            },
        };
        let foreign_data = self.has_foreign_data(staged, record);
        let mut warnings = vec![
            "Plugins are native programs. RustHost does not confine them: this one can do \
             anything the account that runs RustHost can do"
                .to_owned(),
        ];
        if candidate.publisher.is_none() {
            warnings.push("Nobody signed this package, so its origin cannot be checked".to_owned());
        }
        if foreign_data {
            warnings.push(if candidate.publisher.is_none() {
                "Settings or state of another package with this ID exist, and nothing proves that \
                 this one is from the same publisher"
                    .to_owned()
            } else {
                "Settings or state from another publisher's plugin with this ID exist".to_owned()
            });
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
            trust: trust_label(id, candidate.publisher.as_ref(), false),
            source: source_name(&candidate.origin).to_owned(),
            target: manifest.target.clone(),
            size: staged.package.size(),
            lifecycle: manifest.process.lifecycle,
            operations: manifest
                .operations
                .iter()
                .map(|operation| OperationView::new(operation, &approved))
                .collect(),
            host: manifest.host.clone(),
            calls: calls(&staged.package).into_iter().collect(),
            notes,
            warnings,
            rejected_settings: self.rejected_settings(&staged.package)?,
            foreign_data,
        })
    }

    /// Whether there are settings or state that this package has no claim to.
    ///
    /// A key proves who made two packages. Without one, only the very package
    /// that was installed last is known.
    fn has_foreign_data(&self, staged: &Staged, record: Option<&Record>) -> bool {
        let new = staged.candidate.publisher.as_ref();
        let is_known = record.is_some_and(|record| match (&record.publisher, new) {
            (None, None) => record.digest == staged.package.digest(),
            (old, new) => same_publisher(old.as_ref(), new, &self.sources()),
        });
        !is_known && self.engine.store.has_kept_data(&staged.candidate.id)
    }

    /// Saved values that a new version does not accept.
    fn rejected_settings(&self, package: &PluginPackage) -> Result<Vec<String>> {
        let id = &package.manifest.id;
        let settings = self.engine.store.settings(id)?.unwrap_or_default();
        let secrets = self.engine.store.secrets(id)?;
        Ok(settings
            .problems(package, &secrets)
            .into_iter()
            .filter(|problem| !problem.missing)
            .map(|problem| format!("{} {}", problem.key, problem.message))
            .collect())
    }

    fn keep(&self, prepared: Prepared) {
        let mut waiting = lock(&self.prepared);
        while waiting.len() >= MAX_PREPARED {
            waiting.remove(0);
        }
        waiting.push(prepared);
    }

    fn discard_old(&self) {
        lock(&self.prepared).retain(|prepared| prepared.created.elapsed() < MAX_AGE);
    }

    pub fn discard(&self, plan: &str) {
        lock(&self.prepared).retain(|prepared| prepared.plan.id != plan);
    }

    /// Take a plan if the confirmation covers everything in it. Otherwise it
    /// keeps waiting.
    fn take(&self, request: &CommitRequest) -> Result<Prepared> {
        self.discard_old();
        let mut waiting = lock(&self.prepared);
        let place = waiting
            .iter()
            .position(|prepared| prepared.plan.id == request.plan)
            .ok_or_else(|| refuse(NOT_FOUND, "this installation expired; prepare it again"))?;
        if let Some(prepared) = waiting.get_mut(place) {
            // Another installation or removal may have left data since.
            for (item, staged) in prepared.plan.items.iter_mut().zip(&prepared.staged) {
                let entry = self.engine.entry(&item.id);
                item.foreign_data =
                    self.has_foreign_data(staged, entry.as_ref().map(|entry| &entry.record));
            }
            check_confirmation(&prepared.plan, request)?;
        }
        Ok(waiting.remove(place))
    }

    /// Activate a prepared plan, dependencies first.
    pub async fn commit(
        self: &Arc<Self>,
        request: CommitRequest,
        phase: Phase,
    ) -> Result<Vec<InstallResult>> {
        let _changes = self.changes.lock().await;
        let prepared = self.take(&request)?;
        if prepared.basis != digests(&self.engine.entries()) {
            return Err(refuse(
                CONFLICT,
                "the installed plugins changed in the meantime; prepare the installation again",
            ));
        }
        if let Some(key) = &prepared.trust_key {
            self.sources().trust(key.clone())?;
        }
        let mut results = Vec::new();
        let mut broken: Option<PackageId> = None;
        for staged in &prepared.staged {
            let candidate = &staged.candidate;
            let outcome = match &broken {
                Some(id) => Err(refuse(
                    super::failure::DEPENDENCY,
                    format!("not installed because {id} failed"),
                )),
                None => self.activate(staged, &request, &phase).await,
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

    /// Returns whether the plugin is enabled, and why not if it should be.
    async fn activate(
        self: &Arc<Self>,
        staged: &Staged,
        request: &CommitRequest,
        phase: &Phase,
    ) -> Result<(bool, Option<String>)> {
        let id = &staged.candidate.id;
        let old = self.engine.entry(id);
        let active = old.as_ref().filter(|entry| entry.record.installed);
        phase(
            format!("Installing {id} {}", staged.candidate.version),
            None,
        );
        if let Some(plugin) = active.and_then(|entry| entry.plugin.as_ref().ok()) {
            self.engine.stop(plugin).await;
        }
        let had_package = self.engine.store.package_dir(id).exists();
        let is_new = !had_package && old.is_none() && !self.engine.store.has_kept_data(id);
        let mut record = Record {
            id: id.clone(),
            version: staged.candidate.version.clone(),
            digest: staged.package.digest(),
            publisher: staged.candidate.publisher.clone(),
            source: match &staged.candidate.origin {
                Origin::Catalogue(listing) => Some(listing.source.clone()),
                Origin::File => None,
            },
            installed: true,
            enabled: active.map_or(request.enable, |entry| entry.record.enabled),
            monitor: active.is_some_and(|entry| entry.record.monitor),
            approved: Approvals {
                operations: staged
                    .package
                    .manifest
                    .operations
                    .iter()
                    .map(|operation| operation.id.clone())
                    .collect(),
                host: staged
                    .package
                    .manifest
                    .host
                    .iter()
                    .map(|host| host.capability)
                    .filter(|capability| !request.without.contains(capability))
                    .collect(),
                calls: calls(&staged.package),
            },
        };
        if let Err(error) = self.put_in_place(staged).await {
            self.restore(id, old, is_new).await;
            return Err(error);
        }
        let started = self.try_new_version(&record, phase).await;
        let plugin = match started {
            Ok(plugin) => plugin,
            Err(error) => {
                self.undo(id, had_package).await;
                self.restore(id, old, is_new).await;
                return Err(error);
            }
        };
        let blocked = self.engine.check_ready(&plugin).err();
        let note = blocked
            .filter(|_| record.enabled)
            .map(|error| error.message);
        // An update keeps the operator's choice; a new plugin is not enabled
        // before it can work.
        record.enabled &= note.is_none() || active.is_some();
        if let Err(error) = self.engine.store.save_record(&record) {
            self.undo(id, had_package).await;
            self.restore(id, old, is_new).await;
            return Err(error);
        }
        if had_package {
            let replaced = active.map(|entry| entry.record.digest.clone());
            let (engine, id) = (Arc::clone(&self.engine), id.clone());
            let finished = blocking(move || {
                let worked = |digest: &str| replaced.as_deref() == Some(digest);
                engine.store.finish_swap(&id, worked);
                Ok(())
            });
            // The update is complete already; the next start would clean up.
            if let Err(error) = finished.await {
                log::error!("{}", error.message);
            }
        }
        let enabled = record.enabled;
        self.engine.set_entry(Entry {
            record,
            plugin: Ok(Arc::clone(&plugin)),
        });
        if enabled {
            self.engine.start(&plugin);
            self.engine.start_waiting(id);
        }
        Ok((enabled, note))
    }

    /// Exchange the files. On failure, the old ones are in place again.
    async fn put_in_place(&self, staged: &Staged) -> Result<()> {
        let (engine, id) = (Arc::clone(&self.engine), staged.candidate.id.clone());
        let folder = staged.folder.clone();
        blocking(move || {
            engine.store.prepare_folder(&id)?;
            engine.store.swap_in(&id, &folder)
        })
        .await
    }

    /// Start the new files once.
    async fn try_new_version(
        self: &Arc<Self>,
        record: &Record,
        phase: &Phase,
    ) -> Result<Arc<Plugin>> {
        let (engine, record) = (Arc::clone(&self.engine), record.clone());
        let plugin = blocking(move || {
            let plugin = engine.activate(&record)?;
            if engine.store.settings(&record.id)?.is_none() {
                engine
                    .store
                    .save_settings(&plugin.package, &super::settings::SettingsFile::default())?;
            }
            Ok(plugin)
        })
        .await?;
        phase(format!("Starting {} once to check it", plugin.id), None);
        let process = self.engine.start_process(&plugin).await?;
        process.stop(PROBE_STOP).await;
        Ok(plugin)
    }

    /// Take the new files out again after [`Self::put_in_place`].
    async fn undo(&self, id: &PackageId, had_package: bool) {
        let (engine, id) = (Arc::clone(&self.engine), id.clone());
        if let Err(error) = blocking(move || engine.store.swap_back(&id, had_package)).await {
            log::error!("{}", error.message);
        }
    }

    /// Use the old files again, or leave nothing of a plugin that is new.
    async fn restore(self: &Arc<Self>, id: &PackageId, old: Option<Entry>, is_new: bool) {
        let (engine, id) = (Arc::clone(&self.engine), id.clone());
        let restored = blocking(move || {
            if is_new {
                engine.store.delete_data(&id)?;
            }
            Ok(old.map(|old| engine.load(old.record)))
        })
        .await;
        match restored {
            Ok(Some(Entry {
                record,
                plugin: Ok(plugin),
            })) if record.enabled => {
                self.engine.start(&plugin);
            }
            Ok(_) => {}
            Err(error) => log::error!("{}", error.message),
        }
    }
}

/// Operations of other plugins that a package declares.
fn calls(package: &PluginPackage) -> BTreeSet<rusthost_package::id::OperationId> {
    package
        .manifest
        .plugins
        .iter()
        .flat_map(|need| need.operations.iter().cloned())
        .collect()
}

fn check_confirmation(plan: &Plan, request: &CommitRequest) -> Result<()> {
    for item in &plan.items {
        let (id, needs) = (&item.id, |what: &str| {
            Err(refuse(NOT_TRUSTED, format!("{}: {what}", item.id)))
        });
        if item.publisher.is_none() && !request.trust_unverified {
            return needs("nobody signed this package; confirm that you trust it anyway");
        }
        if item.foreign_data && !request.reuse_data {
            return needs(
                "settings or state exist that another publisher may have left; confirm that it may \
                 use them, or delete them first",
            );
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
