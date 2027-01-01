//! Startup acknowledgements and supervision of network services.

use std::{collections::HashMap, future::Future, time::Duration};
use tokio::{
    sync::{oneshot, watch},
    task::{Id, JoinSet},
};
use tokio_rustls::TlsAcceptor;

use crate::{
    AppError, Result,
    admin::{self, access::Access},
    console::{Console, ConsoleHandle},
    host::{
        config::{Config, loader::Origins},
        runtime::{
            shutdown::{ServiceOutcome, Shutdown, deadline},
            status::{ListenerRole, ListenerStatus, RuntimeState},
        },
    },
    management::{self, Management},
    platform::logging,
    server::{
        listeners::{self, BindResult, ListenerContext},
        redirect, tls,
    },
};

#[derive(Default)]
pub(super) struct Services {
    tasks: JoinSet<ServiceOutcome>,
    pub(super) console: Option<Console>,
    task_roles: HashMap<Id, ListenerRole>,
    pub(super) plugins: Option<management::Running>,
    hosting: Option<watch::Sender<bool>>,
    pub(super) drain_failed: bool,
    /// Not one of `tasks`: hosting goes on without the administration page.
    pub(super) admin: Option<admin::Running>,
}

impl Services {
    pub(super) fn hosting_signal(&mut self) -> Shutdown {
        let (trigger, signal) = watch::channel(false);
        self.hosting = Some(trigger);
        Shutdown::from_receiver(signal)
    }

    fn stop_listeners(&mut self) {
        if let Some(trigger) = self.hosting.take() {
            trigger.send_replace(true);
        }
    }

    pub(super) async fn pause(&mut self, state: &RuntimeState) -> Result<()> {
        state.set_ready(false);
        self.stop_listeners();
        self.drain(state).await
    }

    pub(super) async fn start(&mut self, context: &ListenerContext) -> Result<()> {
        let config = &context.config;
        if !config.tls.enabled || !config.tls.redirect_http {
            self.start_listener(context, ListenerRole::Http, None)
                .await?;
        }
        if let Some(source) = tls::CertificateSource::select(&config.tls) {
            let role = ListenerRole::Https;
            context.state.set_listener(role, ListenerStatus::Starting);
            match tls::prepare(source, &context.data_dir).await {
                Ok(tls) => self.start_https(context, tls).await?,
                Err(error) => {
                    context
                        .state
                        .set_listener(role, ListenerStatus::Failed(error.to_string()));
                    return Err(error);
                }
            }
        }
        Ok(())
    }

    /// Called once the listeners are up: plugins never delay or stop them.
    pub(super) fn start_plugins(
        &mut self,
        context: &ListenerContext,
        settings_path: std::path::PathBuf,
        restored: bool,
        access: std::sync::Arc<Access>,
    ) -> Management {
        let running = management::Running::start(
            context.data_dir.clone(),
            settings_path,
            restored,
            std::sync::Arc::clone(&context.config),
            listeners::site_ingress(context),
            std::sync::Arc::clone(&context.gate),
            access,
        );
        let management = running.management.clone();
        self.plugins = Some(running);
        management
    }

    /// The page of the operator, if the settings do not turn it off.
    pub(super) fn start_admin(
        &mut self,
        context: &ListenerContext,
        origins: Origins,
        management: Management,
        access: std::sync::Arc<Access>,
        maintenance: tokio::sync::mpsc::Sender<management::maintenance::Maintenance>,
    ) {
        if context.config.admin.enabled {
            self.admin = Some(admin::Running::start(
                context,
                origins,
                management,
                access,
                maintenance,
            ));
        }
    }

    async fn start_https(
        &mut self,
        context: &ListenerContext,
        tls: tls::PreparedTls,
    ) -> Result<()> {
        context.state.set_certificate(tls.cert_status, tls.expires);
        let https = self
            .start_listener(context, ListenerRole::Https, Some(tls.acceptor))
            .await?;
        if context.config.tls.redirect_http {
            self.start_redirect(context, https.port(), &tls.names)
                .await?;
        }
        Ok(())
    }

    async fn start_listener(
        &mut self,
        context: &ListenerContext,
        role: ListenerRole,
        acceptor: Option<TlsAcceptor>,
    ) -> Result<std::net::SocketAddr> {
        let (tx, rx) = oneshot::channel();
        self.spawn(
            role,
            context,
            listeners::serve(role, acceptor, context.clone(), acknowledge_bind(tx, role)),
        );
        wait_for_bind(rx, role).await
    }

    async fn start_redirect(
        &mut self,
        context: &ListenerContext,
        tls_port: u16,
        certificate_names: &[String],
    ) -> Result<()> {
        let role = ListenerRole::Redirect;
        let (tx, rx) = oneshot::channel();
        self.spawn(
            role,
            context,
            redirect::serve(
                context.clone(),
                tls_port,
                redirect::AllowedHosts::new(context.config.server.bind, certificate_names),
                acknowledge_bind(tx, role),
            ),
        );
        wait_for_bind(rx, role).await?;
        Ok(())
    }

    fn spawn(
        &mut self,
        role: ListenerRole,
        context: &ListenerContext,
        future: impl Future<Output = ServiceOutcome> + Send + 'static,
    ) {
        let mut shutdown = context.shutdown.clone();
        let grace = grace(&context.config);
        let task = self.tasks.spawn(async move {
            tokio::pin!(future);
            let started = tokio::select! {
                biased;
                outcome = &mut future => return outcome,
                started = shutdown.wait() => started,
            };
            tokio::select! {
                biased;
                outcome = &mut future => outcome,
                () = tokio::time::sleep_until(deadline(started, grace)) => ServiceOutcome::Aborted,
            }
        });
        self.task_roles.insert(task.id(), role);
    }

    async fn observe_exit(&mut self, state: &RuntimeState, stopping: bool) -> Option<Result<()>> {
        let joined = self.tasks.join_next_with_id().await?;
        let (id, outcome) = match joined {
            Ok(result) => result,
            Err(error) => (
                error.id(),
                ServiceOutcome::Failed("task join failed".to_owned()),
            ),
        };
        let Some(role) = self.task_roles.remove(&id) else {
            return Some(Err(AppError::ServerStartup(format!(
                "untracked service task {id} exited"
            ))));
        };
        let label = role.label();
        let failure = match outcome {
            ServiceOutcome::Drained if stopping => {
                log::info!("{label} drained");
                None
            }
            ServiceOutcome::Drained => Some(format!("{label} stopped unexpectedly")),
            ServiceOutcome::Aborted if stopping => {
                self.drain_failed = true;
                log::warn!("{label} aborted at its shutdown deadline");
                state.set_listener(role, ListenerStatus::Stopped);
                None
            }
            ServiceOutcome::Aborted => Some(format!("{label} aborted unexpectedly")),
            ServiceOutcome::Failed(message) => Some(message),
        };
        let Some(message) = failure else {
            return Some(Ok(()));
        };
        log::error!("{label} failed: {message}");
        state.set_listener(role, ListenerStatus::Failed(message.clone()));
        if stopping {
            return Some(Err(std::io::Error::other(format!(
                "{label} shutdown failed: {message}"
            ))
            .into()));
        }
        Some(Err(AppError::ServerStartup(message)))
    }

    pub(super) async fn wait_for_failure(&mut self, state: &RuntimeState) -> Result<()> {
        while let Some(result) = self.observe_exit(state, false).await {
            result?;
        }
        Err(AppError::ServerStartup(
            "all service tasks exited".to_owned(),
        ))
    }

    async fn drain(&mut self, state: &RuntimeState) -> Result<()> {
        let mut result = Ok(());
        while let Some(exit) = self.observe_exit(state, true).await {
            // Preserve the first failure and still reap every service.
            result = result.and(exit);
        }
        result
    }

    /// Stop everything that was started, however far startup got.
    pub(super) async fn shutdown(
        mut self,
        config: &Config,
        runtime: &RuntimeState,
        console: &ConsoleHandle,
        shutdown: &Shutdown,
        trigger: &watch::Sender<bool>,
    ) -> Result<()> {
        let started = shutdown.begin(trigger);
        self.stop_listeners();
        runtime.set_ready(false);
        log::info!("Shutdown requested — stopping web server and background services...");
        console.show_shutdown();
        let plugins = self.plugins.take();
        let stop_plugins = async {
            if let Some(plugins) = plugins {
                plugins.stop(grace(config)).await;
            }
        };
        let admin = self.admin.take();
        let stop_admin = async {
            if let Some(admin) = admin {
                admin.stop(started, grace(config)).await;
            }
        };
        let (mut result, (), ()) = tokio::join!(self.drain(runtime), stop_plugins, stop_admin);
        if let Some(console) = self.console.take() {
            result = result.and(console.close().await);
        }
        let access_log = tokio::task::spawn_blocking(logging::shutdown_access_log)
            .await
            .map_err(|error| {
                AppError::LogInit(format!("Access log shutdown task failed: {error}"))
            });
        log::info!("RustHost shutdown complete.");
        logging::flush();
        result.and(access_log)
    }
}

/// Every service shares one grace period, measured from the same signal.
const fn grace(config: &Config) -> Duration {
    Duration::from_secs(config.server.shutdown_grace_secs)
}

fn acknowledge_bind(
    tx: oneshot::Sender<BindResult>,
    role: ListenerRole,
) -> impl FnOnce(BindResult) {
    move |result| {
        if tx.send(result).is_err() {
            log::debug!("{} bind acknowledgement receiver closed", role.label());
        }
    }
}

async fn wait_for_bind(
    rx: oneshot::Receiver<BindResult>,
    role: ListenerRole,
) -> Result<std::net::SocketAddr> {
    let label = role.label();
    match tokio::time::timeout(Duration::from_secs(10), rx).await {
        Ok(Ok(result)) => result.map_err(AppError::ServerStartup),
        Ok(Err(_)) => Err(AppError::ServerStartup(format!(
            "{label} exited before acknowledging its bind"
        ))),
        Err(_) => Err(AppError::ServerStartup(format!(
            "Timed out waiting for {label} to bind (10 s)"
        ))),
    }
}

#[cfg(test)]
#[path = "../../tests/unit/lifecycle/services.rs"]
mod tests;
