//! Managing a data directory from another process, whether or not an instance
//! is running.

use std::{io, path::Path, sync::Arc, time::Duration};

use rusthost_plugin::{framing, stream::StreamGrant};
use tokio::{io::AsyncWriteExt as _, sync::watch, time::sleep};
use tokio_util::sync::CancellationToken;

use super::{
    CallError, Event, Management, Phase, ProgressSink, Request, Response,
    control::{self, KIND},
    open,
};
use crate::{
    admin::access::Access,
    app::lifecycle::activate,
    host::config::{self, Config},
    platform::storage::{instance_lock, managed},
    plugins::{
        engine::Environment,
        failure::{Result, code, failed, refuse},
    },
};

/// How often to look for the control socket of an instance that just started.
const ATTEMPTS: u32 = 20;
const RETRY: Duration = Duration::from_millis(250);
const STOP_GRACE: Duration = Duration::from_secs(10);

enum Mode {
    Direct(Management),
    Remote(StreamGrant),
}

pub struct Client {
    mode: Mode,
}

/// The settings, or the defaults if there is no file.
///
/// # Errors
/// Fails if the file cannot be read or used.
pub fn load_config(settings_path: &Path) -> Result<Config> {
    match settings_path.try_exists() {
        Ok(true) => {
            config::loader::load(settings_path).map_err(failed("settings.toml cannot be used"))
        }
        Ok(false) => Ok(Config::default()),
        Err(error) => Err(failed("settings.toml could not be read")(error)),
    }
}

impl Client {
    /// Use the running instance of `data_dir`, or become its only user.
    ///
    /// # Errors
    /// Fails if neither is possible.
    pub async fn connect(data_dir: &Path, settings_path: &Path) -> Result<Self> {
        let config = load_config(settings_path)?;
        managed::site(data_dir, &config, settings_path)
            .map_err(failed("The managed site is unsafe"))?;
        for _ in 0..ATTEMPTS {
            let lock = instance_lock::acquire(data_dir)
                .map_err(failed("The data directory cannot be used"))?;
            if let Some(lock) = lock {
                // A restore can have finished while we waited for the lock.
                let config = load_config(settings_path)?;
                managed::site(data_dir, &config, settings_path)
                    .map_err(failed("The managed site is unsafe"))?;
                let environment = Environment {
                    data_dir: data_dir.to_owned(),
                    settings_path: settings_path.to_owned(),
                    config: Arc::new(config),
                    ingress: None,
                    run_services: false,
                };
                let gate = activate::gate(data_dir);
                let access = Arc::new(Access::open(data_dir)?);
                // An error is the answer to every action that needs plugins.
                let opened = open(environment, gate, Some(lock)).await;
                if let Ok(manager) = &opened {
                    manager.engine.start_enabled();
                }
                let (_, manager) = watch::channel(Some(opened));
                return Ok(Self {
                    mode: Mode::Direct(Management {
                        access,
                        manager,
                        activity: Arc::default(),
                    }),
                });
            }
            if let Ok(access) = control::read_access(data_dir) {
                let grant = StreamGrant::new(access.address, KIND.to_owned(), access.token);
                if grant.open().await.is_ok() {
                    return Ok(Self {
                        mode: Mode::Remote(grant),
                    });
                }
            }
            sleep(RETRY).await;
        }
        Err(refuse(
            code::UNAVAILABLE,
            "RustHost is running with this data directory but does not answer",
        ))
    }

    /// Whether a running instance does the work.
    #[must_use]
    pub const fn is_remote(&self) -> bool {
        matches!(self.mode, Mode::Remote(_))
    }

    /// # Errors
    /// Returns what the service answered, or that the connection failed.
    pub async fn request(
        &self,
        request: Request,
        progress: ProgressSink,
        cancel: CancellationToken,
    ) -> Result<Response> {
        match &self.mode {
            Mode::Direct(management) => management.handle(request, progress, cancel).await,
            Mode::Remote(grant) => ask(grant, &request, &progress, &cancel).await,
        }
    }

    /// Stop everything that was started for this client.
    pub async fn close(self) {
        if let Mode::Direct(management) = &self.mode
            && let Ok(manager) = management.manager().await
        {
            manager.app.stop(STOP_GRACE).await;
            manager.engine.shutdown(STOP_GRACE).await;
        }
    }
}

async fn ask(
    grant: &StreamGrant,
    request: &Request,
    progress: &ProgressSink,
    cancel: &CancellationToken,
) -> Result<Response> {
    let lost = failed::<io::Error>;
    let mut stream = grant
        .open()
        .await
        .map_err(lost("RustHost stopped answering"))?;
    if cancel.is_cancelled() {
        return Err(CallError::new(code::CANCELLED, "the call was cancelled"));
    }
    framing::write_async(&mut stream, request)
        .await
        .map_err(lost("The request could not be sent"))?;
    // After dispatch only the instance knows whether cancellation took
    // effect. Keep the reader alive, even across a partially received frame.
    let (mut reader, mut writer) = tokio::io::split(stream);
    let mut interrupted = false;
    loop {
        let event = framing::read_async(&mut reader);
        tokio::pin!(event);
        let event = tokio::select! {
            answer = &mut event => answer,
            () = cancel.cancelled(), if !interrupted => {
                interrupted = true;
                if let Err(error) = writer.write_all(&[0]).await {
                    log::debug!("The cancellation request could not be sent: {error}");
                }
                event.await
            }
        }
        .map_err(lost("The answer could not be read. The outcome is unknown"))?;
        match event {
            Some(Event::Phase(Phase { text, fraction })) => progress(text, fraction),
            Some(Event::Finished(response)) => return Ok(*response),
            Some(Event::Failed(error)) => return Err(error),
            None => {
                return Err(refuse(
                    code::UNAVAILABLE,
                    "RustHost stopped before it answered. The outcome is unknown",
                ));
            }
        }
    }
}
