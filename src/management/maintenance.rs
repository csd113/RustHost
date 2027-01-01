//! The supervisor owns the instance lock and the hosting tasks throughout.
//! Only the authenticated admin can ask it for a stopped Backup call.

use std::{sync::Arc, time::Duration};

use tokio::sync::{OwnedRwLockReadGuard, OwnedRwLockWriteGuard, mpsc, oneshot};
use tokio_util::sync::CancellationToken;

use super::{CallRequest, Management, ProgressSink, Request, Response, Running, handle, open};
use crate::{
    app::lifecycle::activate::{self, Gate},
    plugins::{
        engine::Environment,
        failure::{CONFLICT, CallError, Result, code, refuse},
        integrations::backup,
    },
};

pub struct Outcome {
    pub response: Response,
    pub activation: String,
    pub ready: bool,
}

pub struct Reservation<'a> {
    slot: mpsc::Permit<'a, Maintenance>,
    exclusive: OwnedRwLockWriteGuard<()>,
}

pub struct Maintenance {
    request: CallRequest,
    progress: ProgressSink,
    cancel: CancellationToken,
    reply: oneshot::Sender<Result<Outcome>>,
    // Held through the restart, even if the operator disconnects.
    _exclusive: OwnedRwLockWriteGuard<()>,
}

fn busy() -> CallError {
    refuse(
        CONFLICT,
        "Hosting maintenance is in progress. Wait for it to finish",
    )
}

impl Management {
    pub(super) fn enter(&self) -> Result<OwnedRwLockReadGuard<()>> {
        Arc::clone(&self.activity)
            .try_read_owned()
            .map_err(|_busy| busy())
    }

    pub(crate) async fn reserve_maintenance<'a>(
        &self,
        supervisor: &'a mpsc::Sender<Maintenance>,
    ) -> Result<Reservation<'a>> {
        // Let short status reads finish. Do not queue behind another long job.
        let exclusive = tokio::time::timeout(
            Duration::from_millis(500),
            Arc::clone(&self.activity).write_owned(),
        )
        .await
        .map_err(|_busy| {
            refuse(
                "maintenance-busy",
                "Another operation is running. Wait for it to finish",
            )
        })?;
        let slot = supervisor.try_reserve().map_err(|_error| busy())?;
        Ok(Reservation { slot, exclusive })
    }

    pub(crate) async fn maintenance(
        &self,
        reservation: Reservation<'_>,
        request: CallRequest,
        progress: ProgressSink,
        cancel: CancellationToken,
    ) -> Result<Outcome> {
        if request.operation.plugin().as_str() != backup::ID || !backup::needs_stop(&request) {
            return Err(refuse(
                code::INVALID_ARGUMENTS,
                "Invalid maintenance request",
            ));
        }
        match self.manager().await {
            Ok(manager) => {
                let plugin = manager.engine.usable(request.operation.plugin())?;
                plugin.callable(request.operation.as_str(), &request.args)?;
                if request.operation.as_str() != "rusthost-backup.recover" {
                    backup::context(&manager.engine.environment)?;
                }
            }
            Err(error) if request.operation.as_str() != "rusthost-backup.recover" => {
                return Err(error);
            }
            Err(_) => {}
        }
        self.access.invalidate_reviews();
        let (reply, answer) = oneshot::channel();
        reservation.slot.send(Maintenance {
            request,
            progress,
            cancel,
            reply,
            _exclusive: reservation.exclusive,
        });
        answer.await.map_err(|_closed| {
            refuse(
                code::UNAVAILABLE,
                "Hosting stopped. Check recovery before continuing",
            )
        })?
    }
}

impl Maintenance {
    pub fn cancel(&self) {
        self.cancel.cancel();
    }

    pub fn report(&self, phase: &str) {
        (self.progress)(phase.to_owned(), None);
    }

    pub fn finish(self, answer: Result<Outcome>) {
        let _ = self.reply.send(answer);
    }

    pub async fn dispatch(&self, environment: Environment) -> Result<Response> {
        let gate = activate::gate(&environment.data_dir);
        let stopped = open(environment, gate, None).await?;
        stopped.engine.start_enabled();
        let result = handle(
            &stopped,
            Request::Call(self.request.clone()),
            Arc::clone(&self.progress),
            self.cancel.clone(),
        )
        .await;
        stopped.engine.shutdown(Duration::from_secs(10)).await;
        result
    }
}

impl Running {
    pub(crate) fn started(&self) -> bool {
        self.opening.is_finished()
    }

    /// Withdraw the live manager before closing the app and all plugin workers.
    pub(crate) async fn pause(&self) -> Result<()> {
        let previous = self.opened.send_replace(Some(Err(refuse(
            CONFLICT,
            "Hosting is stopped. Check Backup & Restore for recovery",
        ))));
        if let Some(Ok(services)) = previous {
            let drained = services.app.drain_for_maintenance().await;
            services.engine.shutdown(Duration::from_secs(10)).await;
            if !drained {
                return Err(refuse(
                    code::UNAVAILABLE,
                    "Application work did not drain. Restart RustHost before recovery",
                ));
            }
        }
        Ok(())
    }

    pub(crate) async fn restart(
        &self,
        environment: Environment,
        gate: Gate,
        initial: crate::app::Mode,
    ) -> Result<()> {
        let services = open(environment, Arc::clone(&gate), None).await?;
        gate.send_replace(initial);
        services.start_plugins();
        services.app.resume().await;
        self.opened.send_replace(Some(Ok(services)));
        Ok(())
    }
}
