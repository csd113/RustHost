//! What an operator can do with plugins, independent of any interface.

use std::{
    collections::{BTreeMap, BTreeSet, VecDeque},
    sync::{Arc, Mutex, MutexGuard, OnceLock},
};

use rusthost_package::{id::PackageId, plugin::PluginPackage};
use tokio_util::sync::CancellationToken;

use super::{
    engine::{Engine, Entry, Inactive},
    failure::{
        CONFLICT, CallError, NOT_FOUND, Result, SETTINGS_INVALID, code, invalid_package, refuse,
    },
    installation::{
        compatibility,
        fetch::Fetcher,
        found::Found,
        github,
        install::{
            Phase, Prepared, Wanted, blocking, candidates, compatible, dependency_views, installed,
            newest, unless_cancelled,
        },
        resolve::Candidate,
        sources::{self, SourceView, Sources},
        store::{Approvals, Record},
    },
    integrations::{
        backup,
        tor::{self, TorView},
    },
    plugin::{Configuration, Plugin, PluginState, lock},
    supervision::monitor::{self, Usage},
    views::{
        AvailablePlugin, Dependent, OperationView, Overview, PackageView, PluginDetails,
        PluginView, SourceCheck, plain_text, signature_text, trust_label,
    },
};
use crate::{
    app::lifecycle::activate::Host,
    host::config::package::{
        SettingChange, SettingView, SettingsFile, SettingsText, clear_saved_secret, edit_secret,
    },
};

pub struct Manager {
    pub engine: Arc<Engine>,
    pub app: Arc<Host>,
    /// Serializes short writes and admission of longer changes. Backup needs
    /// exclusive access to the entire store.
    pub(super) changes: tokio::sync::Mutex<()>,
    reserved: Mutex<Vec<Arc<Scope>>>,
    pub(super) prepared: Mutex<Vec<Arc<Prepared>>>,
    sources: Arc<Mutex<Sources>>,
    /// Only blocking workers serialize source writes and trust-sensitive
    /// handoffs. Calls read the last published snapshot during validation.
    pub(super) source_changes: Mutex<()>,
    fetcher: OnceLock<Fetcher>,
    found: Found,
}

/// A missing provider can be referenced by several plans at once. Installing
/// it is exclusive, since that can add a grant or close a dependency cycle.
#[derive(Default)]
pub(super) struct Scope {
    pub exclusive: BTreeSet<PackageId>,
    missing: BTreeSet<PackageId>,
}

impl Scope {
    /// Follow grants in both directions. During installation also follow
    /// ungranted declarations towards providers, including failed activations.
    pub fn for_change(
        entries: &BTreeMap<PackageId, Entry>,
        targets: &BTreeSet<PackageId>,
        dependencies: Option<&BTreeSet<PackageId>>,
    ) -> Self {
        let mut links = BTreeMap::<_, Vec<_>>::new();
        for (id, entry) in entries {
            for provider in entry.record.approved.calls.keys() {
                links.entry(id).or_default().push(provider);
                links.entry(provider).or_default().push(id);
            }
            // The plan supplies the new declarations for its targets. An
            // ungranted reference dropped by a replacement is no longer an
            // edge in the graph that the resolver has to verify.
            if dependencies.is_some() && !targets.contains(id) {
                for need in entry.needs().unwrap_or_default() {
                    if !entry.record.approved.calls.contains_key(&need.id) {
                        links.entry(id).or_default().push(&need.id);
                    }
                }
            }
        }
        let mut scope = Self::default();
        let mut pending: Vec<_> = targets
            .iter()
            .chain(dependencies.into_iter().flatten())
            .collect();
        while let Some(id) = pending.pop() {
            if !targets.contains(id) && !entries.get(id).is_some_and(|entry| entry.record.installed)
            {
                scope.missing.insert(id.clone());
            } else if scope.exclusive.insert(id.clone()) {
                pending.extend(links.get(id).into_iter().flatten().copied());
            }
        }
        scope
    }

    fn contains(&self, id: &PackageId) -> bool {
        self.exclusive.contains(id) || self.missing.contains(id)
    }
}

/// Keep a plugin and its callers and providers stable through startup and
/// rollback. Dropping the operation releases its reservation on every exit.
pub struct Reservation<'a> {
    reserved: &'a Mutex<Vec<Arc<Scope>>>,
    scope: Arc<Scope>,
}

impl Drop for Reservation<'_> {
    fn drop(&mut self) {
        lock(self.reserved).retain(|other| !Arc::ptr_eq(other, &self.scope));
    }
}

fn busy(id: &PackageId) -> CallError {
    refuse(
        CONFLICT,
        format!("{id} is part of a change in progress. Try again when it finishes"),
    )
}

impl Manager {
    pub fn new(engine: Arc<Engine>, app: Arc<Host>) -> Result<Arc<Self>> {
        engine.available()?;
        let sources = Arc::clone(engine.sources.as_ref().map_err(Clone::clone)?);
        Ok(Arc::new(Self {
            sources,
            source_changes: Mutex::new(()),
            engine,
            app,
            changes: tokio::sync::Mutex::new(()),
            reserved: Mutex::default(),
            prepared: Mutex::default(),
            fetcher: OnceLock::new(),
            found: Found::default(),
        }))
    }

    pub(super) fn sources(&self) -> MutexGuard<'_, Sources> {
        lock(&self.sources)
    }

    /// Keep the shared snapshot available while verifying and syncing the
    /// new one. Writers and final publication checks use the same order.
    pub(super) fn edit_sources(
        &self,
        change: impl FnOnce(&mut Sources) -> Result<()>,
    ) -> Result<()> {
        let _writing = lock(&self.source_changes);
        let mut updated = self.sources().clone();
        change(&mut updated)?;
        *self.sources() = updated;
        Ok(())
    }

    pub async fn update_sources(
        self: &Arc<Self>,
        change: impl FnOnce(&mut Sources) -> Result<()> + Send + 'static,
    ) -> Result<()> {
        let owner = Arc::clone(self);
        blocking(move || owner.edit_sources(change)).await
    }

    pub(super) fn exclusive(&self) -> Result<tokio::sync::MutexGuard<'_, ()>> {
        self.changes
            .try_lock()
            .ok()
            .filter(|_| lock(&self.reserved).is_empty())
            .ok_or_else(|| {
                refuse(
                    CONFLICT,
                    "A plugin change or Backup operation is in progress",
                )
            })
    }

    async fn change(&self, id: &PackageId) -> Result<tokio::sync::MutexGuard<'_, ()>> {
        let guard = self.changes.lock().await;
        if lock(&self.reserved).iter().any(|scope| scope.contains(id)) {
            return Err(busy(id));
        }
        Ok(guard)
    }

    /// Caller holds `changes` until admission. Only missing references may overlap.
    pub(super) fn reserve(&self, scope: Scope) -> Result<Reservation<'_>> {
        let mut reserved = lock(&self.reserved);
        for other in reserved.iter() {
            if let Some(id) = scope
                .exclusive
                .iter()
                .find(|id| other.contains(id))
                .or_else(|| other.exclusive.intersection(&scope.missing).next())
            {
                return Err(busy(id));
            }
        }
        let scope = Arc::new(scope);
        reserved.push(Arc::clone(&scope));
        drop(reserved);
        Ok(Reservation {
            reserved: &self.reserved,
            scope,
        })
    }

    pub(crate) async fn reserve_approval(
        &self,
        plan: &str,
        without: &BTreeSet<String>,
    ) -> Result<Reservation<'_>> {
        let _changes = self.changes.lock().await;
        let ids = self.app.reviewed_plugins(plan, without)?;
        self.reserve(Scope::for_change(&self.engine.entries(), &ids, None))
    }

    /// Created when something is downloaded for the first time.
    pub fn fetcher(&self) -> Result<&Fetcher> {
        if self.fetcher.get().is_none() {
            // Another task may have been faster, which is just as good.
            drop(self.fetcher.set(Fetcher::new()?));
        }
        self.fetcher
            .get()
            .ok_or_else(|| refuse(code::INTERNAL, "downloads are not possible"))
    }

    /// The live activation is not proof that the record still belongs to
    /// it after an operator restore. Never overwrite a different record.
    fn checked_entry(&self, id: &PackageId) -> Result<Entry> {
        let entry = self.engine.installed(id)?;
        self.engine.store.check_record(id, Some(&entry.record))?;
        Ok(entry)
    }

    fn plugin(&self, id: &PackageId) -> Result<(Entry, Arc<Plugin>)> {
        let entry = self.checked_entry(id)?;
        let plugin = Self::settings_plugin(&entry)?;
        Ok((entry, plugin))
    }

    fn settings_plugin(entry: &Entry) -> Result<Arc<Plugin>> {
        if let Some(Inactive::Settings(plugin)) = &entry.inactive {
            plugin.generation.check_installed()?;
            Ok(Arc::clone(plugin))
        } else {
            entry.plugin.clone()
        }
    }

    pub fn dependents(&self, id: &PackageId) -> Vec<Dependent> {
        let affected = Self::dependent_plugins(id, &self.engine.entries());
        let application = self.app.dependent_on(id, &affected);
        affected.into_values().chain(application).collect()
    }

    /// Trace approved calls back to their users. A path is required only
    /// when every edge is required. A second, stronger path supersedes the
    /// first, so even damaged cycles cannot make the walk unbounded.
    pub(super) fn dependent_plugins(
        id: &PackageId,
        entries: &BTreeMap<PackageId, Entry>,
    ) -> BTreeMap<PackageId, Dependent> {
        let mut users = BTreeMap::<_, Vec<_>>::new();
        for entry in entries.values().filter(|entry| entry.record.installed) {
            for (provider, grant) in &entry.record.approved.calls {
                // Grants survive a damaged package. Only a verified
                // declaration can establish that a dependency is optional.
                let required = entry
                    .needs()
                    .and_then(|needs| needs.iter().find(|need| need.id == *provider))
                    .is_none_or(|need| need.required);
                users.entry(provider).or_default().push((
                    &entry.record,
                    required,
                    &grant.operations,
                ));
            }
        }
        let mut pending = VecDeque::from([(id, true)]);
        let mut affected = BTreeMap::<PackageId, Dependent>::new();
        while let Some((child, required)) = pending.pop_front() {
            for &(record, direct, operations) in users.get(child).into_iter().flatten() {
                let required = required && direct;
                if record.id == *id
                    || affected
                        .get(&record.id)
                        .is_some_and(|old| old.required || !required)
                {
                    continue;
                }
                affected.insert(
                    record.id.clone(),
                    Dependent {
                        id: record.id.clone(),
                        application: false,
                        via: (child != id).then(|| child.clone()),
                        operations: operations.clone(),
                        required,
                        enabled: record.enabled,
                    },
                );
                if record.enabled {
                    pending.push_back((&record.id, required));
                }
            }
        }
        affected
    }

    /// # Errors
    /// Fails if enabled plugins need `id` and the operator did not confirm.
    async fn check_dependents(self: &Arc<Self>, id: &PackageId, confirmed: bool) -> Result<()> {
        if confirmed {
            return Ok(());
        }
        let (manager, target) = (Arc::clone(self), id.clone());
        let affected: Vec<String> = blocking(move || Ok(manager.dependents(&target)))
            .await?
            .into_iter()
            .filter(|dependent| dependent.enabled)
            .map(|dependent| {
                if dependent.required {
                    format!("{} will stop working", dependent.label())
                } else {
                    format!("{} will lose a feature", dependent.label())
                }
            })
            .collect();
        if affected.is_empty() {
            return Ok(());
        }
        Err(refuse(
            super::failure::DEPENDENCY,
            format!("{id} is in use: {}", affected.join(", ")),
        ))
    }

    /// Replace the running activation with a fresh one.
    async fn reload(&self, entry: Entry) -> Result<Entry> {
        if let Ok(plugin) = &entry.plugin {
            self.engine.stop(plugin).await;
        }
        let engine = Arc::clone(&self.engine);
        let entry = blocking(move || Ok(engine.load(entry.record))).await?;
        if entry.record.enabled
            && let Ok(plugin) = &entry.plugin
        {
            self.engine.start(plugin);
        }
        Ok(entry)
    }

    pub async fn enable(&self, id: &PackageId) -> Result<()> {
        let _changes = self.change(id).await?;
        let mut entry = self.checked_entry(id)?;
        if entry.record.enabled {
            return entry.plugin.map(|_| ());
        }
        // A disabled plugin has no restart action. Retry a failed activation
        // from the checked files so an operator can repair it in place.
        if entry.plugin.is_err() {
            entry = self.reload(entry).await?;
        }
        let plugin = entry.plugin.clone()?;
        let settings = self.engine.settings(&plugin)?;
        let secrets = self.engine.store.secrets(id)?;
        let configuration = Configuration::new(&plugin.package, &settings, &secrets);
        configuration.ready.as_ref().map_err(Clone::clone)?;
        self.engine.check_dependencies(&plugin)?;
        // A disabled activation may still have values from an earlier failed
        // attempt. Launch with exactly the files validated by this attempt.
        plugin.check_frames(&configuration.values)?;
        plugin.set_values(configuration);
        if plugin.is_component() {
            self.engine.probe_component(&plugin, None).await?;
        }
        entry.record.enabled = true;
        self.engine.store.save_record(&entry.record)?;
        self.engine.set_entry(entry);
        self.engine.start(&plugin);
        Ok(())
    }

    pub async fn disable(self: &Arc<Self>, id: &PackageId, confirmed: bool) -> Result<()> {
        let _changes = self.change(id).await?;
        let mut entry = self.checked_entry(id)?;
        if !entry.record.enabled {
            return Ok(());
        }
        self.check_dependents(id, confirmed).await?;
        entry.record.enabled = false;
        self.engine.store.save_record(&entry.record)?;
        self.engine.set_entry(entry.clone());
        self.reload(entry).await?;
        Ok(())
    }

    pub async fn restart(&self, id: &PackageId, phase: &Phase) -> Result<()> {
        let changes = self.change(id).await?;
        let entry = self.checked_entry(id)?;
        if !entry.record.enabled {
            return Err(refuse(code::DISABLED, format!("{id} is disabled")));
        }
        backup::check_change(&self.engine.environment.data_dir, id)?;
        let _reserved = self.reserve(Scope::for_change(
            &self.engine.entries(),
            &BTreeSet::from([id.clone()]),
            None,
        ))?;
        drop(changes);
        phase(format!("Draining {id} {}", entry.record.version), None);
        if let Ok(plugin) = &entry.plugin {
            self.engine.stop(plugin).await;
        }
        self.resume_plugin(entry.record, phase).await
    }

    /// Restart or roll back without publishing a partly started activation.
    pub(super) async fn resume_plugin(&self, record: Record, phase: &Phase) -> Result<()> {
        let name = format!("{} {}", record.id, record.version);
        phase(format!("Restarting {name}"), None);
        let engine = Arc::clone(&self.engine);
        let mut entry = blocking(move || Ok(engine.read_entry(record))).await?;
        let record = &entry.record;
        let ready = async {
            let plugin = entry.plugin.clone()?;
            let service = if record.enabled {
                self.engine.check_ready(&plugin)?;
                phase(format!("Checking startup health of {name}"), None);
                self.engine.probe(&plugin, true, true, phase, None).await?
            } else {
                None
            };
            if record.enabled {
                let previous = self.engine.entry(&record.id);
                plugin.record_restart(previous.as_ref().map(|entry| entry.plugin.as_deref()));
            }
            if let Err(error) = self
                .engine
                .store
                .check_record(&record.id, Some(record))
                .and_then(|()| self.engine.publish(record.clone(), &plugin, service, false))
            {
                plugin
                    .stop_processes(std::time::Duration::from_secs(5))
                    .await;
                return Err(error);
            }
            if record.enabled {
                self.engine.start(&plugin);
            }
            Ok(())
        }
        .await;
        match ready {
            Ok(()) => {
                phase(format!("{name} restored"), Some(1.0));
                Ok(())
            }
            Err(error) => {
                if error.code == SETTINGS_INVALID
                    && let Ok(plugin) = &entry.plugin
                {
                    plugin.set_service(None);
                    entry.inactive = Some(Inactive::Settings(Arc::clone(plugin)));
                    entry.plugin = Err(error.clone());
                } else {
                    entry.fail(error.clone());
                }
                self.engine.set_entry(entry);
                Err(error)
            }
        }
    }

    /// Remove the package. Settings, secrets and state stay.
    pub async fn remove(self: &Arc<Self>, id: &PackageId, confirmed: bool) -> Result<()> {
        let _changes = self.change(id).await?;
        backup::check_change(&self.engine.environment.data_dir, id)?;
        let mut entry = self.checked_entry(id)?;
        self.check_dependents(id, confirmed).await?;
        if let Ok(plugin) = &entry.plugin {
            self.engine.stop(plugin).await;
        }
        let installed = entry.record.clone();
        entry.record.installed = false;
        entry.record.enabled = false;
        entry.record.monitor = false;
        entry.record.approved = Approvals::default();
        let (engine, id) = (Arc::clone(&self.engine), id.clone());
        blocking(move || {
            let removal = engine
                .store
                .check_record(&id, Some(&installed))
                .and_then(|()| engine.store.settle_state(&installed))
                .and_then(|()| engine.store.save_record(&entry.record));
            // A write can report a sync error after publishing. Only resume
            // the old activation when its record is still authoritative.
            if let Err(error) = &removal
                && engine.store.check_record(&id, Some(&entry.record)).is_err()
            {
                let original = engine.load(installed);
                if original.record.enabled
                    && let Ok(plugin) = original.plugin
                {
                    engine.start(&plugin);
                }
                return Err(error.clone());
            }
            engine.monitor.forget(&id);
            engine.load(entry.record);
            removal?;
            engine.store.remove_package(&id)
        })
        .await
    }

    /// Delete the settings, secrets and state of a removed plugin.
    pub async fn delete_data(&self, id: &PackageId) -> Result<()> {
        let _changes = self.change(id).await?;
        backup::check_change(&self.engine.environment.data_dir, id)?;
        let entry = self.engine.entry(id);
        self.engine
            .store
            .check_record(id, entry.as_ref().map(|entry| &entry.record))?;
        match entry {
            Some(entry) if entry.record.installed => {
                return Err(refuse(CONFLICT, format!("remove {id} first")));
            }
            None if !self.engine.store.has_kept_data(id) => {
                return Err(refuse(NOT_FOUND, format!("{id} has no data")));
            }
            _ => {}
        }
        let (engine, id) = (Arc::clone(&self.engine), id.clone());
        blocking(move || {
            engine.store.delete_data(&id)?;
            engine.forget(&id);
            Ok(())
        })
        .await
    }

    pub fn settings(&self, id: &PackageId) -> Result<Vec<SettingView>> {
        let (_, plugin) = self.plugin(id)?;
        let settings = self.engine.settings(&plugin)?;
        let secrets = self.engine.store.secrets(id)?;
        Ok(settings.views(&plugin.package, &secrets))
    }

    /// Apply changes to the settings, all or none. With `check_only`, nothing
    /// is saved. Returns whether any saved value still needs a restart.
    pub async fn change_settings(
        &self,
        id: &PackageId,
        changes: &[SettingChange],
        check_only: bool,
    ) -> Result<bool> {
        let _changes = self.change(id).await?;
        let entry = self.checked_entry(id)?;
        // A damaged file can still be reset as a whole.
        let resets = matches!(changes.first(), Some(SettingChange::ResetAll));
        let mut settings = match self.engine.store.settings(id) {
            Err(_) if resets => SettingsFile::default(),
            settings => settings?.unwrap_or_default(),
        };
        let plugin = match Self::settings_plugin(&entry) {
            Ok(plugin) => plugin,
            Err(_) if entry.plugin.is_err() && !changes.is_empty() => {
                let file = settings
                    .repair(changes)
                    .map_err(|problem| refuse(SETTINGS_INVALID, problem))?;
                if !check_only {
                    self.engine.store.save_settings(id, &file)?;
                }
                return Ok(false);
            }
            Err(error) => return Err(error),
        };
        let secrets = self.engine.store.secrets(id)?;
        let file = settings
            .edit(&plugin.package, changes, &secrets)
            .map_err(|problem| refuse(SETTINGS_INVALID, problem))?;
        let values = Configuration::new(&plugin.package, &settings, &secrets);
        self.save_values(entry, &plugin, &file, values, check_only)
            .await
    }

    /// Set a secret, or clear it with `None`.
    pub async fn set_secret(
        &self,
        id: &PackageId,
        name: &str,
        value: Option<String>,
    ) -> Result<bool> {
        let _changes = self.change(id).await?;
        let entry = self.checked_entry(id)?;
        let mut secrets = self.engine.store.secrets(id)?;
        let plugin = match Self::settings_plugin(&entry) {
            Ok(plugin) => plugin,
            Err(_) if entry.plugin.is_err() && value.is_none() => {
                let file = clear_saved_secret(secrets, name)
                    .map_err(|problem| refuse(SETTINGS_INVALID, problem))?;
                self.engine.store.save_settings(id, &file)?;
                return Ok(false);
            }
            Err(error) => return Err(error),
        };
        let settings = self.engine.settings(&plugin)?;
        let file = edit_secret(&plugin.package, &settings, &mut secrets, name, value)
            .map_err(|problem| refuse(SETTINGS_INVALID, problem))?;
        let values = Configuration::new(&plugin.package, &settings, &secrets);
        self.save_values(entry, &plugin, &file, values, false).await
    }

    async fn save_values(
        &self,
        mut entry: Entry,
        plugin: &Arc<Plugin>,
        file: &SettingsText,
        configuration: Configuration,
        check_only: bool,
    ) -> Result<bool> {
        // A service must either have a startup snapshot for check_frames
        // or take one after both the file and in-memory values are current.
        let guard = plugin.launches.read().await;
        plugin.check_frames(&configuration.values)?;
        if check_only {
            return Ok(false);
        }
        self.engine.store.save_settings(&plugin.id, file)?;
        let restart_needed = plugin.set_values(configuration);
        drop(guard);
        if entry.plugin.is_err() {
            // The rejected values are gone. Keep calls unavailable until
            // an explicit restart has checked the replacement settings.
            let enabled = entry.record.enabled;
            entry.plugin = Err(refuse(
                code::UNAVAILABLE,
                "Settings saved. Restart the plugin to check startup health",
            ));
            self.engine.set_entry(entry);
            return Ok(enabled);
        }
        if entry.record.enabled {
            // Also starts a persistent plugin that waited for a value.
            self.engine.start(plugin);
        }
        Ok(restart_needed)
    }

    pub async fn set_monitor(&self, id: &PackageId, enabled: bool) -> Result<()> {
        let _changes = self.change(id).await?;
        let mut entry = self.checked_entry(id)?;
        entry.record.monitor = enabled;
        self.engine.store.save_record(&entry.record)?;
        self.engine.set_entry(entry);
        if !enabled {
            self.engine.monitor.forget(id);
        }
        Ok(())
    }

    pub fn usage(&self, id: &PackageId) -> Result<Usage> {
        let entry = self.checked_entry(id)?;
        Ok(self.engine.monitor.usage(&entry))
    }

    pub fn report(&self, id: &PackageId) -> Result<String> {
        let (entry, plugin) = self.plugin(id)?;
        Ok(monitor::report(&plugin, &self.engine.monitor.usage(&entry)))
    }

    pub fn source_views(&self) -> Vec<SourceView> {
        // Release the shared lock before reading and validating cached catalogues.
        let sources = self.sources().clone();
        sources.views()
    }

    /// Ask one source, or all of them, for their catalogue. This and
    /// installing are the only times this host contacts anybody.
    pub async fn check_sources(self: &Arc<Self>, name: Option<&str>) -> Result<Vec<SourceCheck>> {
        let names = self.sources().names();
        let mut checks = Vec::new();
        for source in names
            .into_iter()
            .filter(|known| name.is_none_or(|name| name == known))
        {
            let error = self.check_source(&source).await.err();
            checks.push(SourceCheck { source, error });
        }
        if checks.is_empty() {
            return Err(refuse(NOT_FOUND, "there is no source with this name"));
        }
        Ok(checks)
    }

    async fn check_source(self: &Arc<Self>, name: &str) -> Result<()> {
        let sources = self.sources().clone();
        let name = name.to_owned();
        let (source, address) =
            blocking(move || Ok((sources.identity(&name)?, sources.address(&name)?))).await?;
        let result = self.download_catalogue(&source, &address).await;
        if let Err(error) = &result {
            let message = error.message.clone();
            self.update_sources(move |sources| {
                sources.refresh_failed(&source, &message);
                Ok(())
            })
            .await?;
        }
        result
    }

    async fn download_catalogue(
        self: &Arc<Self>,
        source: &sources::SourceId,
        address: &str,
    ) -> Result<()> {
        if source.is_official() {
            let catalogue = github::catalogue(self.fetcher()?).await?;
            return self
                .update_sources(move |sources| sources.accept_official(&catalogue))
                .await;
        }
        let (bytes, signature) = sources::download(self.fetcher()?, address).await?;
        let source = source.clone();
        self.update_sources(move |sources| {
            if sources.identity(&source.name)? != source {
                return Err(refuse(CONFLICT, "the source changed during download"));
            }
            sources.accept(&source.name, &bytes, &signature)
        })
        .await
    }

    /// Download the catalogues that `wanted` may come from.
    ///
    /// One that cannot be read stops the installation: without it, another
    /// publisher could look like the only one. A source without a usable key
    /// offers nothing, so it is not contacted and only matters if it is the last.
    pub async fn refresh(
        self: &Arc<Self>,
        wanted: &[Wanted],
        phase: &Phase,
        cancel: &CancellationToken,
    ) -> Result<()> {
        let known = self.sources().names();
        let mut names = BTreeSet::new();
        for wanted in wanted {
            let Wanted::Plugin {
                id,
                source,
                version: _,
            } = wanted
            else {
                continue;
            };
            let installed = self.engine.installed(id).ok();
            let current = installed
                .and_then(|entry| entry.record.source)
                .map(|source| source.name)
                .filter(|name| known.contains(name));
            match source.clone().or(current) {
                Some(name) => drop(names.insert(name)),
                None => names.extend(known.iter().cloned()),
            }
        }
        let explain = |source: &str, mut error: CallError| {
            error.message = format!("{source}: {}", error.message);
            error
        };
        let mut unusable = None;
        let mut is_checked = false;
        for name in names {
            let sources = self.sources().clone();
            let requested = name.clone();
            let address = blocking(move || sources.address(&requested)).await;
            if let Err(error) = address {
                unusable.get_or_insert_with(|| explain(&name, error));
                continue;
            }
            phase(format!("Downloading the catalogue of {name}"), None);
            unless_cancelled(cancel, self.check_source(&name))
                .await
                .map_err(|error| explain(&name, error))?;
            is_checked = true;
        }
        match unusable {
            Some(error) if !is_checked => Err(error),
            _ => Ok(()),
        }
    }

    /// How Tor hosting is doing.
    pub fn tor(&self) -> Result<TorView> {
        let id = tor::plugin_id()?;
        let Ok(entry) = self.engine.installed(&id) else {
            return Ok(TorView::not_installed(id));
        };
        let sources = self.sources().clone();
        let plugin = self.view(&entry, &sources, None);
        let status = entry.plugin.ok().and_then(|plugin| plugin.health().status);
        Ok(TorView::new(plugin, status.as_ref()))
    }

    /// Everything the downloaded catalogues offer.
    pub fn available(&self) -> Vec<AvailablePlugin> {
        let entries = self.engine.entries();
        let sources = self.sources().clone();
        let offers = sources.offers();
        let mut available = Vec::new();
        for offer in &offers {
            for entry in &offer.catalogue.plugins {
                let mut releases: Vec<_> = compatible(entry)
                    .filter(|(release, _)| release.version.pre.is_empty())
                    .collect();
                releases.sort_by_key(|(release, _)| std::cmp::Reverse(&release.version));
                let newest = releases.first();
                available.push(AvailablePlugin {
                    id: entry.id.clone(),
                    name: plain_text(&entry.name),
                    summary: plain_text(&entry.summary),
                    source: offer.source.name.clone(),
                    trust: trust_label(
                        &entry.id,
                        offer.key.as_ref(),
                        Some(&offer.source),
                        &sources,
                    ),
                    publisher: offer.key.clone(),
                    version: newest.map(|(release, _)| release.version.clone()),
                    versions: releases
                        .iter()
                        .map(|(release, _)| release.version.clone())
                        .collect(),
                    target: newest.map(|(_, artifact)| artifact.target.clone()),
                    size: newest.map(|(_, artifact)| artifact.size),
                    notes: newest
                        .map_or_else(String::new, |(release, _)| plain_text(&release.notes)),
                    installed: entries
                        .get(&entry.id)
                        .filter(|entry| entry.record.installed)
                        .map(|entry| entry.record.version.clone()),
                });
            }
        }
        available
    }

    /// Changes to either catalogue view, independent of the package folder
    /// scan. An external edit can withdraw offers without a local write.
    pub(crate) fn catalogue_state(&self) -> impl serde::Serialize + use<> {
        // A CLI refresh can replace a cache while it is being verified.
        // Never report that intermediate result under the old revision.
        let (sources, offers) = loop {
            let sources = self.sources().clone();
            let offers = sources.current_offers();
            if sources.catalogue_revision == self.sources().catalogue_revision {
                break (sources, offers);
            }
        };
        let usable = offers.as_ref().map(|offers| {
            offers
                .iter()
                .map(|offer| offer.source.name.clone())
                .collect::<Vec<_>>()
        });
        // Resolve badges from the same verified bytes as the usable list.
        // The separate folder watcher never needs to open the catalogues.
        let offers = candidates(offers.as_deref().unwrap_or_default());
        let plugins: Vec<_> = installed(&self.engine.entries())
            .into_iter()
            .map(|(id, present)| {
                let update = newest(&id, None, None, Some(&present), &offers, &sources)
                    .ok()
                    .flatten();
                (
                    id,
                    present.version,
                    update.map(|item| item.version.clone()),
                    update
                        .and_then(|item| item.source())
                        .map(|source| source.name.clone()),
                )
            })
            .collect();
        (sources.catalogue_revision, usable, plugins)
    }

    /// Installed plugins and packages that wait in the plugins folder.
    /// Blocking.
    pub fn overview(&self) -> Result<Overview> {
        self.scan_plugins(true)
    }

    pub(crate) fn scan_plugins(&self, include_updates: bool) -> Result<Overview> {
        let entries = self.engine.entries();
        let sources = self.sources().clone();
        let updates = include_updates.then(|| (installed(&entries), candidates(&sources.offers())));
        let plugins = entries
            .values()
            .filter(|entry| entry.record.installed)
            .map(|entry| {
                let id = &entry.record.id;
                let update = updates.as_ref().and_then(|(present, offers)| {
                    newest(id, None, None, present.get(id), offers, &sources)
                        .ok()
                        .flatten()
                });
                self.view(entry, &sources, update)
            })
            .collect();
        let catalogue_revision = sources.catalogue_revision;
        drop(sources);
        let limits = self.engine.store.limits();
        let (paths, mut damaged) = self.engine.store.found()?;
        let mut found = self.found.look(paths, |path| {
            PluginPackage::open(path, limits)
                .map(|package| (package.manifest.id, package.manifest.version))
                .map_err(|error| invalid_package(error).message)
        });
        found.append(&mut damaged);
        let kept = entries
            .into_iter()
            .filter(|(id, entry)| !entry.record.installed && self.engine.store.has_kept_data(id))
            .map(|(id, _)| id)
            .collect();
        Ok(Overview {
            plugins,
            catalogue_revision,
            found,
            kept,
        })
    }

    fn view(&self, entry: &Entry, sources: &Sources, update: Option<&Candidate>) -> PluginView {
        let record = &entry.record;
        let (state, problem) = self.engine.state(entry);
        let plugin = entry.plugin.as_deref().ok();
        let health = plugin.map(Plugin::health);
        let report = health
            .as_ref()
            .filter(|_| state == PluginState::Running)
            .and_then(|health| health.status.as_ref());
        PluginView {
            id: record.id.clone(),
            name: entry.plugin.as_ref().map_or_else(
                |_| record.id.to_string(),
                |plugin| plugin.package.manifest.name.clone(),
            ),
            version: record.version.clone(),
            enabled: record.enabled,
            state,
            service: report.map(|status| status.state),
            message: problem.or_else(|| report?.message.as_deref().map(plain_text)),
            last_restart: health.and_then(|health| health.last_restart),
            restart_needed: plugin.is_some_and(Plugin::restart_needed),
            trust: trust_label(
                &record.id,
                record.publisher.as_ref(),
                record.source.as_ref(),
                sources,
            ),
            publisher: record.publisher.clone(),
            source: record
                .source
                .as_ref()
                .map_or_else(|| "local file".to_owned(), |source| source.name.clone()),
            monitored: record.monitor,
            update: update.map(|candidate| candidate.version.clone()),
            update_source: update
                .and_then(|candidate| candidate.source())
                .map(|source| source.name.clone()),
        }
    }

    pub fn details(&self, id: &PackageId) -> Result<PluginDetails> {
        let (entry, plugin) = self.plugin(id)?;
        let entries = self.engine.entries();
        let present = installed(&entries);
        let sources = self.sources().clone();
        let offers = candidates(&sources.offers());
        let update = newest(id, None, None, present.get(id), &offers, &sources)?;
        let view = self.view(&entry, &sources, update);
        let manifest = &plugin.package.manifest;
        let health = plugin.health();
        Ok(PluginDetails {
            plugin: view,
            component_interface: plugin
                .is_component()
                .then(|| rusthost_package::manifest::COMPONENT_INTERFACE.to_owned()),
            target: manifest.target.clone(),
            withheld: manifest
                .host
                .iter()
                .map(|need| need.capability)
                .filter(|capability| !plugin.approved.host.contains(capability))
                .collect(),
            description: manifest.description.clone(),
            license: manifest.license.clone(),
            homepage: manifest.homepage.clone(),
            issues: manifest.issues.clone(),
            lifecycle: manifest.entry.lifecycle(),
            operations: manifest
                .operations
                .iter()
                .map(|operation| OperationView::new(operation, &plugin.approved.operations))
                .collect(),
            host: plugin.approved.host.iter().copied().collect(),
            dependencies: dependency_views(
                manifest.plugins.iter().map(|need| (id, need)),
                &entries,
                &[],
                &offers,
                &sources,
            ),
            dependents: self.dependents(id),
            status: health.status,
            restarts: health.restarts,
            last_failure: health.last_failure,
            counts: plugin.counts(),
            size: plugin.package.size(),
        })
    }
}

/// Check the exact WIT signatures for package inspection without executing the guest.
pub fn check_interface(package: &PluginPackage) -> Result<()> {
    if package.manifest.entry.is_component() {
        super::component::compile(package, None)?;
    }
    Ok(())
}

/// Describe the already validated package without reopening its path.
pub fn inspect(package: &PluginPackage) -> PackageView {
    let manifest = &package.manifest;
    let limits = rusthost_package::manifest::LimitKey::ALL
        .into_iter()
        .map(|key| {
            let shown = key.unit().display(manifest.limits.get(key).default);
            (key.name().to_owned(), serde_json::Value::from(shown))
        })
        .collect();
    PackageView {
        id: manifest.id.clone(),
        name: manifest.name.clone(),
        version: manifest.version.clone(),
        description: manifest.description.clone(),
        license: manifest.license.clone(),
        target: manifest.target.clone(),
        digest: package.digest(),
        size: package.size(),
        signature: signature_text(package.is_signed(), package.claimed_key_id()),
        lifecycle: manifest.entry.lifecycle(),
        operations: manifest
            .operations
            .iter()
            .map(|operation| OperationView::new(operation, &BTreeSet::new()))
            .collect(),
        host: manifest.host.clone(),
        dependencies: manifest
            .plugins
            .iter()
            .map(|need| {
                let kind = if need.required {
                    "required"
                } else {
                    "optional"
                };
                format!("{} {} ({kind}): {}", need.id, need.version, need.reason)
            })
            .collect(),
        limits: serde_json::Value::Object(limits),
        incompatible: compatibility::problem(&manifest.target, &manifest.protocol),
    }
}
