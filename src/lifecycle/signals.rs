//! Operating-system signals that stop the server or reload the site.

use futures::{
    future::BoxFuture,
    stream::{self, BoxStream},
};

use crate::Result;

pub(super) struct Signals {
    /// Resolves once on the first request to stop.
    pub(super) stop: BoxFuture<'static, ()>,
    /// Yields once per reload request; repeated requests may be merged.
    pub(super) reload: BoxStream<'static, ()>,
}

impl Signals {
    /// Install the handlers. A signal delivered from here on is remembered
    /// until `stop` or `reload` is polled, however long startup takes.
    ///
    /// # Errors
    /// Fails if the operating system refuses a handler: the server could then
    /// neither drain connections nor close Tor cleanly when stopped.
    #[cfg(unix)]
    pub(super) fn register() -> Result<Self> {
        use tokio::signal::unix::{SignalKind, signal};

        let mut interrupt = signal(SignalKind::interrupt())?;
        let mut terminate = signal(SignalKind::terminate())?;
        let mut hangup = signal(SignalKind::hangup())?;
        Ok(Self {
            stop: Box::pin(async move {
                tokio::select! {
                    _ = interrupt.recv() => log::info!("Interrupt received — shutting down gracefully."),
                    _ = terminate.recv() => log::info!("SIGTERM received — shutting down gracefully."),
                }
            }),
            reload: Box::pin(stream::poll_fn(move |cx| hangup.poll_recv(cx))),
        })
    }

    #[cfg(windows)]
    pub(super) fn register() -> Result<Self> {
        let mut interrupt = tokio::signal::windows::ctrl_c()?;
        Ok(Self {
            stop: Box::pin(async move {
                if interrupt.recv().await.is_some() {
                    log::info!("Ctrl-C received — shutting down gracefully.");
                }
            }),
            reload: Box::pin(stream::pending()),
        })
    }
}
