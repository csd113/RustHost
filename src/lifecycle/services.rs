//! Startup acknowledgements and supervision of network services.

use std::{collections::HashMap, future::Future, time::Duration};
use tokio::{
    sync::{oneshot, watch},
    task::{Id, JoinSet},
};

use crate::{
    AppError, Result,
    config::Config,
    console::{self, ConsoleHandle},
    logging,
    runtime::{
        shutdown::{ServiceOutcome, Shutdown, ShutdownClass, deadline, drain_tasks},
        status::{AcmeStatus, ListenerRole, ListenerStatus, RuntimeState, TorFailure, TorPhase},
    },
    server::{
        listeners::{self, BindResult, ListenerContext},
        redirect,
    },
    tls, tor,
};

#[derive(Clone, Copy)]
enum Service {
    Listener(ListenerRole),
    Acme,
    Tor,
}

impl Service {
    const fn label(self) -> &'static str {
        match self {
            Self::Listener(role) => role.label(),
            Self::Acme => "TLS/ACME",
            Self::Tor => "Tor service",
        }
    }

    const fn grace(self, config: &Config) -> Duration {
        let class = match self {
            Self::Listener(role) => role.shutdown_class(),
            Self::Acme => ShutdownClass::Acme,
            Self::Tor => ShutdownClass::Tor,
        };
        class.grace(config)
    }
}

#[derive(Default)]
pub(super) struct Services {
    tasks: JoinSet<ServiceOutcome>,
    pub(super) console_tasks: JoinSet<()>,
    task_roles: HashMap<Id, Service>,
    acme_guard: Option<tls::acme::AcmeInitGuard>,
}

impl Services {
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
        if config.tor.enabled {
            // Publish now: the task may first run after startup is announced.
            context.state.set_tor(TorPhase::Starting, None);
            let address = self
                .start_listener(context, ListenerRole::TorIngress, None)
                .await?;
            self.spawn(
                Service::Tor,
                context,
                tor::serve(
                    context.data_dir.clone(),
                    address,
                    super::instance::connection_limit(config)?,
                    context.state.clone(),
                    context.shutdown.clone(),
                    Service::Tor.grace(config),
                ),
            );
        }
        Ok(())
    }

    async fn start_https(
        &mut self,
        context: &ListenerContext,
        tls: tls::PreparedTls,
    ) -> Result<()> {
        context.state.set_certificate(tls.cert_status);
        let https = self
            .start_listener(context, ListenerRole::Https, Some(tls.acceptor))
            .await?;
        if context.config.tls.redirect_http {
            self.start_redirect(context, https.port()).await?;
        }
        // Issuance validates over these listeners, so it waits for both to bind.
        if let Some((events, guard)) = tls.acme {
            context.state.set_acme(AcmeStatus::Starting);
            self.acme_guard = Some(guard);
            self.spawn(
                Service::Acme,
                context,
                events.run(context.state.clone(), context.shutdown.clone()),
            );
        }
        Ok(())
    }

    async fn start_listener(
        &mut self,
        context: &ListenerContext,
        role: ListenerRole,
        acceptor: Option<tls::Acceptor>,
    ) -> Result<std::net::SocketAddr> {
        let (tx, rx) = oneshot::channel();
        self.spawn(
            Service::Listener(role),
            context,
            listeners::serve(role, acceptor, context.clone(), acknowledge_bind(tx, role)),
        );
        wait_for_bind(rx, role).await
    }

    async fn start_redirect(&mut self, context: &ListenerContext, tls_port: u16) -> Result<()> {
        let role = ListenerRole::Redirect;
        let (tx, rx) = oneshot::channel();
        self.spawn(
            Service::Listener(role),
            context,
            redirect::serve(
                context.clone(),
                tls_port,
                super::redirect_hosts::allowed(&context.config),
                acknowledge_bind(tx, role),
            ),
        );
        wait_for_bind(rx, role).await?;
        Ok(())
    }

    fn spawn(
        &mut self,
        service: Service,
        context: &ListenerContext,
        future: impl Future<Output = ServiceOutcome> + Send + 'static,
    ) {
        let mut shutdown = context.shutdown.clone();
        let grace = service.grace(&context.config);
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
        self.task_roles.insert(task.id(), service);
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
        let Some(service) = self.task_roles.remove(&id) else {
            return Some(Err(AppError::ServerStartup(format!(
                "untracked service task {id} exited"
            ))));
        };
        let label = service.label();
        let failure = match outcome {
            ServiceOutcome::Drained if stopping => {
                log::info!("{label} drained");
                None
            }
            ServiceOutcome::Drained => Some(format!("{label} stopped unexpectedly")),
            ServiceOutcome::Aborted if stopping => {
                log::warn!("{label} aborted at its shutdown deadline");
                publish_aborted(state, service);
                None
            }
            ServiceOutcome::Aborted => Some(format!("{label} aborted unexpectedly")),
            ServiceOutcome::Failed(message) => Some(message),
        };
        if let Some(message) = failure {
            log::error!("{label} failed: {message}");
            publish_failure(state, service, message.clone());
            if matches!(service, Service::Listener(_)) {
                if stopping {
                    return Some(Err(std::io::Error::other(format!(
                        "{label} shutdown failed: {message}"
                    ))
                    .into()));
                }
                return Some(Err(AppError::ServerStartup(message)));
            }
        }
        Some(Ok(()))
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
        runtime.set_ready(false);
        log::info!("Shutdown requested — stopping web server and background services...");
        let tor_running = config.tor.enabled && !self.tasks.is_empty();
        if tor_running {
            log::info!(
                "Tor cleanup may take up to {} s while active streams close.",
                config.tor.shutdown_grace_secs
            );
        }
        console.show_shutdown(tor_running);
        let mut result = self.drain(runtime).await;
        // The input and render tasks must release the terminal before cleanup.
        let console_deadline = deadline(started, ShutdownClass::Clearnet.grace(config));
        if let ServiceOutcome::Failed(message) =
            drain_tasks(&mut self.console_tasks, console_deadline, "Console").await
        {
            result = result.and(Err(AppError::Console(message)));
        }
        drop(self.acme_guard.take());
        let access_log = tokio::task::spawn_blocking(logging::shutdown_access_log)
            .await
            .map_err(|error| {
                AppError::LogInit(format!("Access log shutdown task failed: {error}"))
            });
        log::info!("RustHost shutdown complete.");
        logging::flush();
        console::cleanup();
        result.and(access_log)
    }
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

fn publish_failure(state: &RuntimeState, service: Service, message: String) {
    match service {
        Service::Listener(role) => state.set_listener(role, ListenerStatus::Failed(message)),
        Service::Acme => state.set_acme(AcmeStatus::Failed(message)),
        // The service publishes its own reason; only a lost task has none.
        Service::Tor => {
            if !matches!(state.read().tor, TorPhase::Failed(_)) {
                state.set_tor(TorPhase::Failed(TorFailure::Internal), None);
            }
        }
    }
}

fn publish_aborted(state: &RuntimeState, service: Service) {
    match service {
        Service::Listener(role) => state.set_listener(role, ListenerStatus::Stopped),
        Service::Acme => state.set_acme(AcmeStatus::Stopped),
        Service::Tor => state.set_tor(TorPhase::Stopped, None),
    }
}

#[cfg(test)]
mod tests {
    use super::{ListenerRole, ListenerStatus, RuntimeState, Service, ServiceOutcome, Services};

    fn add_listener(services: &mut Services, role: ListenerRole, outcome: ServiceOutcome) {
        let task = services.tasks.spawn(async move { outcome });
        services
            .task_roles
            .insert(task.id(), Service::Listener(role));
    }

    #[tokio::test]
    async fn drain_preserves_failure_and_reaps_the_other_listeners() {
        let state = RuntimeState::new(None);
        let mut services = Services::default();
        add_listener(
            &mut services,
            ListenerRole::Http,
            ServiceOutcome::Failed("child task failed".into()),
        );
        add_listener(&mut services, ListenerRole::Https, ServiceOutcome::Drained);
        assert!(
            matches!(services.drain(&state).await, Err(error) if error.to_string().contains("child task failed"))
        );
        assert!(services.tasks.is_empty() && services.task_roles.is_empty());
        assert!(matches!(state.read().http, ListenerStatus::Failed(_)));
    }

    #[tokio::test]
    async fn deadline_abort_is_expected_only_during_shutdown() {
        let state = RuntimeState::new(None);
        let mut services = Services::default();
        add_listener(&mut services, ListenerRole::Http, ServiceOutcome::Aborted);
        assert!(services.drain(&state).await.is_ok());
        assert_eq!(state.read().http, ListenerStatus::Stopped);
        add_listener(&mut services, ListenerRole::Http, ServiceOutcome::Aborted);
        assert!(matches!(
            services.observe_exit(&state, false).await,
            Some(Err(_))
        ));
    }
}
