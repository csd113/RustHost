//! The one management service. The command line, the terminal console and later
//! the browser console are its clients.
//!
//! [`Management`] answers a [`Request`] and reports real phases while it
//! works. [`client::Client`] does the same for another process: it finds out
//! whether an instance is running and either asks it or works directly.

pub mod app_text;
pub mod client;
mod control;
pub(crate) mod diagnostics;
pub(crate) mod history;
pub(crate) mod maintenance;
pub mod packages;
pub mod text;

use std::{ops::ControlFlow, path::PathBuf, sync::Arc, time::Duration};

use rusthost_package::{id::PackageId, signature::PublisherKey};
use serde::{Deserialize, Serialize};
use tokio::{
    sync::watch,
    task::{JoinHandle, spawn_blocking},
    time::Instant,
};
use tokio_util::sync::CancellationToken;

pub use crate::admin::access::{AdminState, AdminView, Protected};
pub use crate::app::{
    lifecycle::install::AppPackageRequest,
    views::{
        AppPlan, AppSummary, AppView, ChangeKind, KeptData, PlannedCapability, PlannedPackage,
        PlannedPlugin, PlannedRoute, SetAside, SiteState,
    },
};
pub use crate::host::config::package::{Input, SettingChange, SettingView};
pub use crate::plugins::{
    CallAnswer, ProgressSink,
    failure::{CONFLICT, CallError},
    installation::{
        install::{CommitRequest, Consent, PrepareRequest, Wanted},
        sources::{SourceView, show_key},
    },
    integrations::tor::{TorState, TorView, install_request as tor_install_request},
    jobs::execution::{CallRequest, InputFile, JobState, JobView},
    plugin::PluginState,
    supervision::monitor::{Usage, show_cpu, show_memory},
    views::{
        AffectedPlugin, AvailablePlugin, Change, DependencyView, Dependent, FoundPackage,
        InstallResult, Overview, PackageView, Plan, PlanItem, PluginDetails, PluginView,
        SourceCheck,
    },
};
use crate::{
    admin::access::Access,
    app::lifecycle::activate::{Gate, Host},
    host::config::Config,
    platform::storage::instance_lock::InstanceLock,
    plugins::{
        engine::{Engine, Environment, SiteIngress},
        failure::{Result, code, failed, refuse},
        installation::install::{blocking, unless_cancelled},
        integrations::backup,
        manage::Manager,
        supervision::monitor,
    },
};

/// One action. It has no `Debug` form because it can carry a secret.
#[derive(Clone, Serialize, Deserialize)]
#[serde(tag = "type", content = "data", rename_all = "kebab-case")]
pub enum Request {
    /// Installed plugins, and packages found in the plugins folder.
    Plugins,
    Plugin(PackageId),
    /// Everything the downloaded catalogues offer.
    Available,
    Prepare(PrepareRequest),
    Commit(CommitRequest),
    Discard {
        plan: String,
    },
    Enable(PackageId),
    /// Fails with a list if other plugins need it, unless `confirmed`.
    Disable {
        id: PackageId,
        confirmed: bool,
    },
    Restart(PackageId),
    Remove {
        id: PackageId,
        confirmed: bool,
    },
    DeleteData(PackageId),
    Dependents(PackageId),
    Settings(PackageId),
    ChangeSettings {
        id: PackageId,
        changes: Vec<SettingChange>,
        /// Validate without saving.
        check_only: bool,
    },
    SetSecret {
        id: PackageId,
        name: String,
        /// `None` clears it.
        value: Option<String>,
    },
    Call(CallRequest),
    Jobs,
    CancelJob(u64),
    RetryJob(u64),
    Sources,
    AddSource {
        name: Option<String>,
        location: String,
        key: PublisherKey,
    },
    RemoveSource(String),
    /// Accept `key` instead of `old`, which has to be the key in use.
    ChangeSourceKey {
        name: String,
        old: PublisherKey,
        key: PublisherKey,
    },
    RevokeKey(PublisherKey),
    /// Contacts one source, or all of them.
    CheckUpdates {
        source: Option<String>,
    },
    Monitor {
        id: PackageId,
        enabled: bool,
    },
    Usage(PackageId),
    Report(PackageId),
    /// How Tor hosting is doing. The other actions apply to its plugin.
    Tor,
    /// How the administration page can be reached. This and the next two work
    /// even if the plugins cannot be loaded.
    Admin,
    /// Choose name and password, and end every session.
    SetLogin {
        username: String,
        password: String,
    },
    /// Return to the factory account, which works on this computer only.
    ResetLogin,
    /// What the site serves, and the application if there is one.
    App,
    /// Show the package that waits in a site without an application, or close
    /// the site and check the application that is unpacked in it.
    PreviewApp,
    /// Check a package and unpack it next to the site.
    PrepareApp(AppPackageRequest),
    CheckAppUpdates,
    DownloadAppUpdate {
        sha256: String,
    },
    /// Delete a prepared package.
    DiscardApp {
        plan: String,
    },
    ApproveApp {
        plan: String,
        /// Optional capabilities and plugins that are not approved.
        without: Vec<String>,
    },
    /// Return to static hosting. Fails with a list if private parts of the
    /// application would become public, unless `publish_files`.
    CancelApp {
        publish_files: bool,
    },
    /// Take the code away and keep the data. `approval` is the answer to
    /// [`Self::Authorize`].
    RemoveApp {
        id: PackageId,
        approval: String,
    },
    /// Data of applications that are not installed.
    KeptAppData,
    /// Delete such data for good.
    DeleteAppData {
        id: PackageId,
        /// The ID as the operator typed it, to confirm that this is meant.
        typed: String,
        approval: String,
    },
    /// Check the administrator password for one action.
    Authorize {
        action: Protected,
        password: String,
    },
    /// Look for changed files. Does nothing for a static site.
    ReloadApp,
    AppSettings,
    ChangeAppSettings {
        changes: Vec<SettingChange>,
        check_only: bool,
    },
    SetAppSecret {
        name: String,
        /// `None` clears it.
        value: Option<String>,
    },
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", content = "data", rename_all = "kebab-case")]
pub enum Response {
    Done,
    Overview(Overview),
    Plugin(Box<PluginDetails>),
    Available(Vec<AvailablePlugin>),
    Plan(Plan),
    Installed(Vec<InstallResult>),
    Dependents(Vec<Dependent>),
    Settings(Vec<SettingView>),
    Saved {
        /// Some value takes effect only after a restart.
        restart_needed: bool,
    },
    Answer(CallAnswer),
    Jobs(Vec<JobView>),
    Sources(Vec<SourceView>),
    Checked(Vec<SourceCheck>),
    Usage(Usage),
    Report(String),
    Tor(TorView),
    Admin(AdminView),
    App(AppView),
    AppPlan(Box<AppPlan>),
    /// The code in the site was replaced, and maybe held files of the operator.
    AppChanged(Option<SetAside>),
    KeptAppData(Vec<KeptData>),
    /// Allows one action, once and soon.
    Authorized {
        approval: String,
    },
}

/// What an instance sends back over its control socket.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", content = "data", rename_all = "kebab-case")]
enum Event {
    Phase(Phase),
    Finished(Box<Response>),
    Failed(CallError),
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
struct Phase {
    text: String,
    fraction: Option<f64>,
}

/// The application host and scheduler remain available when plugin trust or
/// storage cannot be opened. Only the plugin manager requires both.
struct Services {
    // A direct operation can outlive the client waiting for its answer.
    _lock: Option<InstanceLock>,
    engine: Arc<Engine>,
    app: Arc<Host>,
    plugins: Result<Arc<Manager>>,
}

impl Services {
    fn start_plugins(&self) {
        self.engine.start_enabled();
        tokio::spawn(monitor::run(Arc::downgrade(&self.engine)));
    }
}

type Opened = Option<Result<Arc<Services>>>;

/// A handle to the service. Cheap to clone.
#[derive(Clone)]
pub struct Management {
    /// The account of the administration page. It needs no plugin.
    access: Arc<Access>,
    manager: watch::Receiver<Opened>,
    activity: Arc<tokio::sync::RwLock<()>>,
}

impl Management {
    /// The manager, once the installed packages have been checked.
    async fn manager(&self) -> Result<Arc<Services>> {
        let mut manager = self.manager.clone();
        let opened = manager.wait_for(Option::is_some).await;
        opened
            .ok()
            .and_then(|opened| opened.clone())
            .unwrap_or_else(|| Err(refuse(code::UNAVAILABLE, "RustHost is stopping")))
    }

    /// The browser watches catalogue changes separately from the folder.
    pub(crate) async fn plugin_state(&self) -> Result<Response> {
        let guard = self.enter()?;
        let manager = self.manager().await?;
        blocking(move || {
            let _guard = guard;
            manager
                .plugins
                .as_ref()
                .map_err(Clone::clone)?
                .scan_plugins(false)
                .map(Response::Overview)
        })
        .await
    }

    pub(crate) async fn catalogue_state(&self) -> Result<impl Serialize + use<>> {
        let guard = self.enter()?;
        let manager = self.manager().await?;
        blocking(move || {
            let _guard = guard;
            Ok(manager
                .plugins
                .as_ref()
                .map_err(Clone::clone)?
                .catalogue_state())
        })
        .await
    }

    pub(crate) fn update_history(&self) -> Vec<String> {
        self.manager
            .borrow()
            .as_ref()
            .and_then(|result| result.as_ref().ok())
            .map_or_default(|services| services.engine.history.recent())
    }

    pub(crate) fn access(&self) -> Arc<Access> {
        Arc::clone(&self.access)
    }

    /// Where the administration page answers, once it does or cannot.
    pub(crate) async fn admin_url(&self) -> Option<String> {
        self.access.settle().await;
        self.access.view().url
    }

    /// The account is not part of the manager, so that a problem with plugins
    /// locks nobody out.
    async fn handle_admin(&self, request: Request) -> ControlFlow<Result<Response>, Request> {
        let done = |()| Response::Done;
        let access = Arc::clone(&self.access);
        ControlFlow::Break(match request {
            Request::Admin => Ok(Response::Admin(access.view())),
            Request::SetLogin { username, password } => {
                finish(async move { access.set(username, password).await })
                    .await
                    .map(done)
            }
            Request::ResetLogin => finish(async move { access.reset().await }).await.map(done),
            Request::Authorize { action, password } => access
                .authorize(None, password, action)
                .await
                .map(|approval| Response::Authorized { approval }),
            request => {
                return match self.check_protected(&request) {
                    Ok(()) => ControlFlow::Continue(request),
                    Err(error) => ControlFlow::Break(Err(error)),
                };
            }
        })
    }

    /// Every client gets here, so none can forget the password.
    fn check_protected(&self, request: &Request) -> Result<()> {
        match request {
            Request::RemoveApp { id, approval } => self
                .access
                .redeem(approval, &Protected::RemoveApp(id.clone())),
            Request::DeleteAppData {
                id,
                typed,
                approval,
            } => {
                // One attempt per password check, even for a mistyped ID.
                self.access
                    .redeem(approval, &Protected::DeleteAppData(id.clone()))?;
                if typed.trim() != id.as_str() {
                    return Err(refuse(
                        code::INVALID_ARGUMENTS,
                        format!("the typed ID is not {id}; nothing was deleted"),
                    ));
                }
                Ok(())
            }
            _ => Ok(()),
        }
    }

    /// Do what `request` asks. A change that has begun is finished even if the
    /// caller stops waiting. `cancel` ends a call, a download and the preparation
    /// of an installation, which change nothing that is installed.
    ///
    /// # Errors
    /// Returns a stable code and a sentence for the operator.
    pub async fn handle(
        &self,
        request: Request,
        progress: ProgressSink,
        cancel: CancellationToken,
    ) -> Result<Response> {
        let request = match self.handle_admin(request).await {
            ControlFlow::Break(answer) => return answer,
            ControlFlow::Continue(request) => request,
        };
        let guard = self.enter()?;
        let manager = self.manager().await?;
        finish(async move {
            let _guard = guard;
            handle(&manager, request, progress, cancel).await
        })
        .await
    }
}

/// Finish `change` even if the caller stops waiting. A file and what is in
/// memory would differ otherwise.
pub(crate) async fn finish<T: Send + 'static>(
    change: impl Future<Output = Result<T>> + Send + 'static,
) -> Result<T> {
    tokio::spawn(change)
        .await
        .map_err(failed("The action stopped unexpectedly"))?
}

/// The application may depend on what an action did to a plugin.
const fn affects_app(request: &Request) -> bool {
    matches!(
        request,
        Request::Commit(_)
            | Request::Enable(_)
            | Request::Restart(_)
            | Request::RemoveSource(_)
            | Request::ChangeSourceKey {
                name: _,
                old: _,
                key: _
            }
            | Request::Disable {
                id: _,
                confirmed: _
            }
            | Request::Remove {
                id: _,
                confirmed: _
            }
            | Request::ChangeSettings {
                id: _,
                changes: _,
                check_only: false,
            }
            | Request::SetSecret {
                id: _,
                name: _,
                value: _
            }
    )
}

async fn handle(
    manager: &Arc<Services>,
    request: Request,
    progress: ProgressSink,
    cancel: CancellationToken,
) -> Result<Response> {
    let affects_app = affects_app(&request);
    let (progress, attempt) = history::track(&request, progress);
    let response = handle_app(manager, request, progress, cancel).await;
    if let Some(attempt) = attempt {
        manager.engine.history.add(&attempt.finish(&response));
    }
    let response = response?;
    if affects_app && let Err(error) = manager.app.refresh_dependencies().await {
        log::debug!("The application did not take the change: {}", error.message);
    }
    Ok(response)
}

/// What concerns the application, and [`answer`] for everything else.
async fn handle_app(
    manager: &Arc<Services>,
    request: Request,
    progress: ProgressSink,
    cancel: CancellationToken,
) -> Result<Response> {
    let done = |()| Response::Done;
    let app = &manager.app;
    let host = Arc::clone(app);
    match request {
        Request::PreviewApp => app
            .preview(progress, &cancel)
            .await
            .map(|plan| Response::AppPlan(Box::new(plan))),
        Request::CheckAppUpdates => {
            app.check_updates(&progress, &cancel).await?;
            blocking(move || Ok(host.view())).await.map(Response::App)
        }
        Request::DownloadAppUpdate { sha256 } => app
            .download_update(&sha256, progress, &cancel)
            .await
            .map(|plan| Response::AppPlan(Box::new(plan))),
        Request::PrepareApp(request) => app
            .prepare_package(request, progress, &cancel)
            .await
            .map(|plan| Response::AppPlan(Box::new(plan))),
        Request::DiscardApp { plan } => app.discard_review(plan).await.map(done),
        Request::ApproveApp { plan, without } => {
            let without = without.into_iter().collect();
            let _reserved = match &manager.plugins {
                Ok(plugins) => Some(plugins.reserve_approval(&plan, &without).await?),
                Err(_) => None,
            };
            app.approve(&plan, without, progress, &cancel)
                .await
                .map(Response::AppChanged)
        }
        Request::RemoveApp { id, approval: _ } => app.remove(&id).await.map(Response::AppChanged),
        Request::KeptAppData => blocking(move || host.kept_data())
            .await
            .map(Response::KeptAppData),
        Request::DeleteAppData {
            id,
            typed: _,
            approval: _,
        } => app.delete_data(&id).await.map(done),
        Request::CancelApp { publish_files } => app.cancel(publish_files).await.map(done),
        Request::ReloadApp => app.reload().await.map(done),
        Request::AppSettings => blocking(move || host.settings())
            .await
            .map(Response::Settings),
        Request::ChangeAppSettings {
            changes,
            check_only,
        } => app.change_settings(changes, check_only).await.map(done),
        Request::SetAppSecret { name, value } => app.set_secret(name, value).await.map(done),
        Request::App => blocking(move || Ok(host.view())).await.map(Response::App),
        request => {
            answer(
                Arc::clone(manager.plugins.as_ref().map_err(Clone::clone)?),
                request,
                progress,
                cancel,
            )
            .await
        }
    }
}

async fn call(
    manager: &Manager,
    request: CallRequest,
    progress: ProgressSink,
    cancel: CancellationToken,
) -> Result<Response> {
    let answer = if request.operation.plugin().as_str() == backup::ID {
        backup::call(manager, request, progress, cancel).await
    } else {
        manager.engine.call(request, progress, cancel).await
    };
    answer.map(Response::Answer)
}

async fn answer(
    manager: Arc<Manager>,
    request: Request,
    progress: ProgressSink,
    cancel: CancellationToken,
) -> Result<Response> {
    let done = |()| Response::Done;
    let saved = |restart_needed| Response::Saved { restart_needed };
    match request {
        Request::Plugins => blocking(move || manager.overview())
            .await
            .map(Response::Overview),
        Request::Plugin(id) => blocking(move || manager.details(&id))
            .await
            .map(|details| Response::Plugin(Box::new(details))),
        Request::Available => blocking(move || Ok(Response::Available(manager.available()))).await,
        Request::Prepare(request) => manager
            .prepare(request, progress, &cancel)
            .await
            .map(Response::Plan),
        Request::Commit(request) => manager
            .commit(request, progress)
            .await
            .map(Response::Installed),
        Request::Discard { plan } => {
            manager.discard(&plan);
            Ok(Response::Done)
        }
        Request::Enable(id) => manager.enable(&id).await.map(done),
        Request::Disable { id, confirmed } => manager.disable(&id, confirmed).await.map(done),
        Request::Restart(id) => manager.restart(&id, &progress).await.map(done),
        Request::Remove { id, confirmed } => manager.remove(&id, confirmed).await.map(done),
        Request::DeleteData(id) => manager.delete_data(&id).await.map(done),
        Request::Dependents(id) => {
            blocking(move || Ok(Response::Dependents(manager.dependents(&id)))).await
        }
        Request::Settings(id) => blocking(move || manager.settings(&id))
            .await
            .map(Response::Settings),
        Request::ChangeSettings {
            id,
            changes,
            check_only,
        } => manager
            .change_settings(&id, &changes, check_only)
            .await
            .map(saved),
        Request::SetSecret { id, name, value } => {
            manager.set_secret(&id, &name, value).await.map(saved)
        }
        Request::Call(request) => call(&manager, request, progress, cancel).await,
        Request::Jobs => Ok(Response::Jobs(manager.engine.jobs.views())),
        Request::CancelJob(id) => manager.engine.jobs.cancel(id).map(done),
        Request::RetryJob(id) => {
            let request = manager.engine.jobs.request(id)?;
            call(&manager, request, progress, cancel).await
        }
        Request::Sources => blocking(move || Ok(Response::Sources(manager.source_views()))).await,
        Request::AddSource {
            name,
            location,
            key,
        } => manager
            .update_sources(move |file| file.add(name, location, key))
            .await
            .map(done),
        Request::RemoveSource(name) => manager
            .update_sources(move |file| file.remove(&name))
            .await
            .map(done),
        Request::ChangeSourceKey { name, old, key } => manager
            .update_sources(move |file| file.change_key(&name, &old, key))
            .await
            .map(done),
        Request::RevokeKey(key) => manager
            .update_sources(move |file| file.revoke(key))
            .await
            .map(done),
        Request::CheckUpdates { source } => {
            unless_cancelled(&cancel, manager.check_sources(source.as_deref()))
                .await
                .map(Response::Checked)
        }
        Request::Monitor { id, enabled } => manager.set_monitor(&id, enabled).await.map(done),
        Request::Usage(id) => manager.usage(&id).map(Response::Usage),
        Request::Report(id) => manager.report(&id).map(Response::Report),
        // Asked every second, and it reads files.
        Request::Tor => blocking(move || manager.tor()).await.map(Response::Tor),
        // Answered before.
        _ => Err(refuse(code::UNAVAILABLE, "this action is not available")),
    }
}

/// The service of a running instance, with its plugins and control socket.
pub struct Running {
    pub management: Management,
    opened: watch::Sender<Opened>,
    control: JoinHandle<()>,
    data_dir: PathBuf,
    opening: JoinHandle<()>,
}

impl Running {
    /// Load and start the plugins in the background, so that the public site
    /// never waits for them. A failure disables plugins and nothing else.
    pub fn start(
        data_dir: PathBuf,
        settings_path: PathBuf,
        restored: bool,
        config: Arc<Config>,
        ingress: SiteIngress,
        gate: Gate,
        access: Arc<Access>,
    ) -> Self {
        let (opened, manager) = watch::channel(None);
        let environment = Environment {
            data_dir: data_dir.clone(),
            settings_path,
            config,
            ingress: Some(ingress),
            run_services: true,
        };
        let startup = opened.clone();
        let opening = tokio::spawn(async move {
            let result = open(environment, Arc::clone(&gate), None).await;
            match &result {
                Ok(manager) => manager.start_plugins(),
                Err(error) => log::error!("Plugins are not available: {}", error.message),
            }
            let app = result.as_ref().ok().map(|manager| Arc::clone(&manager.app));
            startup.send_replace(Some(result));
            if let Some(app) = app {
                app.resume().await;
            }
            if restored {
                let outcome = match &*gate.borrow() {
                    crate::app::Mode::Static => "serving static files",
                    crate::app::Mode::Active(app) if app.check_required().is_ok() => {
                        "application active"
                    }
                    crate::app::Mode::Active(_) | crate::app::Mode::Closed => {
                        "unavailable. Check app status"
                    }
                };
                log::info!("Site after restore recovery: {outcome}");
                let _ = std::io::Write::write_fmt(
                    &mut std::io::stderr(),
                    format_args!("Site after restore recovery: {outcome}\n"),
                );
            }
        });
        let management = Management {
            access,
            manager,
            activity: Arc::default(),
        };
        Self {
            control: tokio::spawn(control::serve(data_dir.clone(), management.clone())),
            data_dir,
            management,
            opened,
            opening,
        }
    }

    /// Stop every plugin and its processes within about `grace`.
    pub async fn stop(self, grace: Duration) {
        self.control.abort();
        // It is cancelled at once, and nobody can connect any more.
        drop(self.control.await);
        if let Err(error) = control::close(&self.data_dir) {
            log::warn!("The control folder could not be removed: {error}");
        }
        let opened = self.opened.borrow().clone();
        self.opening.abort();
        if let Some(Ok(manager)) = opened {
            let started = Instant::now();
            // First, because its jobs run in plugins.
            let share = grace.checked_div(2).unwrap_or_default();
            manager.app.stop(share).await;
            let left = grace.saturating_sub(started.elapsed());
            manager.engine.shutdown(left).await;
        }
    }
}

async fn open(
    environment: Environment,
    gate: Gate,
    lock: Option<InstanceLock>,
) -> Result<Arc<Services>> {
    let engine = spawn_blocking(move || Engine::open(environment))
        .await
        .map_err(failed("Loading the plugins failed"))??;
    let app = Arc::new(Host::new(Arc::clone(&engine), gate));
    let plugins = Manager::new(Arc::clone(&engine), Arc::clone(&app));
    Ok(Arc::new(Services {
        _lock: lock,
        engine,
        app,
        plugins,
    }))
}
