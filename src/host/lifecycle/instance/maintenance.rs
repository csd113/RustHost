//! Only the instance supervisor can take hosting down for Backup. The account,
//! admin listener, control socket and instance lock span every transition.

use std::sync::Arc;

use futures::Stream;
use tokio::sync::Semaphore;
use tokio_util::sync::CancellationToken;

use super::{Hosting, Services, connection_limit, initial_gate, prepare_site, site_reloads};
use crate::{
    app::Mode,
    console::reports::ReportJobs,
    host::config::loader,
    management::maintenance::{Maintenance, Outcome},
    platform::storage::{instance_lock, managed},
    plugins::{
        engine::Environment,
        failure::{Result, code, failed, refuse},
        integrations::backup,
    },
    server::listeners,
};

impl Hosting<'_> {
    pub(super) async fn serve(
        &mut self,
        services: &mut Services,
        mut stop: impl Future<Output = ()> + Unpin,
        mut reload: impl Stream<Item = ()> + Unpin,
    ) -> crate::Result<()> {
        let stopping = CancellationToken::new();
        while !stopping.is_cancelled() {
            let running = self.context.state.read().ready;
            let job = tokio::select! {
                biased;
                () = &mut stop => return Ok(()),
                result = services.wait_for_failure(&self.context.state), if running => return result,
                Some(job) = self.requests.recv() => job,
                () = self.events.run(&mut reload) => return Ok(()),
            };
            // Request cancellation on shutdown, but never detach a worker
            // or drop an exchange that has passed its cancellation point.
            let result = {
                let work = self.maintain(services, &job, &stopping);
                tokio::pin!(work);
                tokio::select! {
                    biased;
                    () = &mut stop => {
                        job.cancel();
                        stopping.cancel();
                        work.await
                    }
                    response = &mut work => response,
                }
            };
            job.finish(result);
        }
        Ok(())
    }

    async fn maintain(
        &mut self,
        services: &mut Services,
        job: &Maintenance,
        stopping: &CancellationToken,
    ) -> Result<Outcome> {
        let running = services.plugins.as_ref().ok_or_else(unavailable)?;
        if services.app_drain_failed || !running.started() {
            return Err(refuse(
                code::UNAVAILABLE,
                "Hosting has not settled. Check startup or restart RustHost",
            ));
        }
        let settings = self.settings.clone().ok_or_else(unavailable)?;
        let data = &self.context.data_dir;
        let environment = Environment {
            data_dir: data.clone(),
            settings_path: settings,
            config: Arc::clone(&self.context.config),
            ingress: None,
            run_services: false,
        };
        job.report("Stopping hosting and draining application and plugin work");
        self.events.reloads.drain().await;
        let drained = services.pause(&self.context.state).await;
        let plugins = services.plugins.as_ref().ok_or_else(unavailable)?;
        if let Err(error) = plugins.pause().await {
            // An application that did not stop may still own its database.
            // Never open a second instance or exchange its files.
            services.app_drain_failed = true;
            return Err(error);
        }
        let response = match drained
            .map_err(failed("Listener shutdown failed"))
            .and_then(|()| worker_stopped(data))
        {
            Ok(()) if !stopping.is_cancelled() => {
                job.report("Hosting stopped. Starting Backup");
                job.dispatch(environment).await
            }
            Ok(()) => return Err(refuse(code::UNAVAILABLE, "RustHost is shutting down")),
            Err(error) => Err(error),
        };
        if stopping.is_cancelled() {
            return response.map(|response| Outcome {
                response,
                activation: "RustHost is shutting down.".into(),
                ready: false,
            });
        }
        job.report("Checking recovery and restarting hosting");
        if let Err(error) = &response
            && crate::app::record::Records::new(data).restore()?.is_some()
        {
            return Err(refuse(
                code::UNAVAILABLE,
                format!(
                    "{}. Hosting remains stopped. Run recovery before continuing",
                    error.message.trim_end_matches('.')
                ),
            ));
        }
        let (ready, activation) = match self.restart(services, job).await {
            Ok(message) => message,
            Err(error) => {
                // Reap even a listener that failed to bind. It never admitted
                // work, so its bind error need not block another recovery.
                if let Err(problem) = services.pause(&self.context.state).await {
                    log::error!("Listener exited during restart: {problem}");
                }
                (
                    false,
                    format!(
                        "Hosting remains stopped. {}. Check settings and run recovery.",
                        error.message
                    ),
                )
            }
        };
        match response {
            Ok(response) => Ok(Outcome {
                response,
                activation,
                ready,
            }),
            Err(mut error) => {
                if !ready {
                    code::UNAVAILABLE.clone_into(&mut error.code);
                }
                error.message = format!("{}. {activation}", error.message.trim_end_matches('.'));
                Err(error)
            }
        }
    }

    async fn restart(
        &mut self,
        services: &mut Services,
        job: &Maintenance,
    ) -> Result<(bool, String)> {
        let settings = self.settings.clone().ok_or_else(unavailable)?;
        let data = self.context.data_dir.clone();
        worker_stopped(&data)?;
        if backup::exchanging(&data)? {
            return Err(refuse(
                code::UNAVAILABLE,
                "An interrupted exchange requires recovery",
            ));
        }
        let (mut config, origins) =
            loader::load_with_origins(&settings).map_err(failed("Cannot reload settings"))?;
        managed::site(&data, &config, &settings).map_err(failed("Unsafe managed site"))?;
        // Restoring settings must not replace the operator's listener or
        // extend access to build folders during an authenticated session.
        let current = &self.context.config;
        config.admin.clone_from(&current.admin);
        config.logging.clone_from(&current.logging);
        config.console.clone_from(&current.console);
        config
            .packages
            .build_folders
            .clone_from(&current.packages.build_folders);
        let config = Arc::new(config);
        let (gate, _) =
            initial_gate(&data, true).map_err(failed("Restore could not be settled"))?;
        let is_static = matches!(*gate.borrow(), Mode::Static);
        let site = prepare_site(
            Arc::clone(&config),
            data.clone(),
            Some(settings.clone()),
            is_static,
        )
        .await
        .map_err(failed("Site preparation failed"))?;
        // Keep all listeners closed to visitors until startup succeeds.
        // An application will publish its own gate only after activation.
        let initial = gate.send_replace(Mode::Closed);
        let context = &mut self.context;
        context.state.reset_hosting();
        context.state.set_site(site.active());
        self.events.site.send_replace(site);
        self.events.mode = gate.subscribe();
        context.gate = Arc::clone(&gate);
        context.shutdown = services.hosting_signal();
        context.budget.semaphore = Arc::new(Semaphore::new(
            connection_limit(&config).map_err(failed("Invalid connection limit"))?,
        ));
        context.config = Arc::clone(&config);
        self.events.packages = config.packages.clone();
        self.events.reloads = site_reloads(
            context,
            self.settings.clone(),
            self.events.management.clone(),
        );
        self.events.reports = ReportJobs::new(
            context,
            self.settings.clone(),
            self.events
                .management
                .as_ref()
                .map(crate::management::Management::access),
        );
        if let Some(admin) = &services.admin {
            admin.hosting_settings(Arc::clone(&config), origins);
        }
        services
            .start(context)
            .await
            .map_err(failed("Hosting startup failed"))?;
        job.report("Checking the site and activating approved applications");
        let running = services.plugins.as_ref().ok_or_else(unavailable)?;
        running
            .restart(
                Environment {
                    data_dir: data,
                    settings_path: settings,
                    config,
                    ingress: Some(listeners::site_ingress(context)),
                    run_services: true,
                },
                gate,
                initial,
            )
            .await?;
        context.state.set_ready(true);
        Ok(match &*context.gate.borrow() {
            Mode::Static => (true, "Static hosting restarted.".into()),
            Mode::Active(app) if app.check_required().is_ok() => (true, "Hosting restarted and the application is active.".into()),
            Mode::Active(_) | Mode::Closed => (false, "Hosting restarted but the application is unavailable. Check Application and its required plugins.".into()),
        })
    }
}

fn worker_stopped(data: &std::path::Path) -> Result<()> {
    if instance_lock::backup_running(data).map_err(failed("Cannot check the Backup worker lock"))? {
        return Err(refuse(
            code::UNAVAILABLE,
            "A Backup worker still owns this instance. Wait before recovery",
        ));
    }
    Ok(())
}

fn unavailable() -> crate::management::CallError {
    refuse(code::UNAVAILABLE, "Backup requires a managed instance")
}
