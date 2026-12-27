//! The continuous work of a persistent plugin.

use std::{path::Path, sync::Arc, time::Duration};

use serde::{Serialize, de::DeserializeOwned};
use serde_json::Value;

use super::{ServiceMain, nested::NestedCall, session::Session};
use crate::protocol::{CallError, PluginMessage, ServiceState, Status, code};

pub struct Service {
    session: Arc<Session>,
}

impl Service {
    pub(super) const fn new(session: Arc<Session>) -> Self {
        Self { session }
    }

    /// Run `main`. Returns an error if it ended before the plugin had to stop,
    /// so that the process ends and the host can restart it.
    pub(super) fn run(self, main: ServiceMain) -> Option<CallError> {
        let work = std::panic::AssertUnwindSafe(|| main(&self));
        let result = std::panic::catch_unwind(work).unwrap_or_else(|_panic| {
            Err(CallError::new(
                code::INTERNAL,
                "the service failed unexpectedly",
            ))
        });
        let failure = (!self.session.is_stopping()).then(|| {
            result
                .err()
                .unwrap_or_else(|| CallError::new(code::INTERNAL, "the service ended by itself"))
        });
        if let Some(error) = &failure {
            self.status(ServiceState::Failed, Some(&error.message), None::<&Value>);
        }
        self.session.end_service();
        failure
    }

    /// Report health. `data` must match the status schema in the manifest.
    pub fn status(
        &self,
        state: ServiceState,
        message: Option<&str>,
        data: Option<&impl Serialize>,
    ) {
        let status = Status {
            state,
            message: message.map(str::to_owned),
            data: data.and_then(|data| serde_json::to_value(data).ok()),
        };
        // A lost connection ends the process; there is nothing to do here.
        let _ = self.session.send(&PluginMessage::Status(status));
    }

    /// The operator's current settings.
    ///
    /// # Errors
    /// Fails if `T` does not match the plugin's settings schema.
    pub fn settings<T: DeserializeOwned>(&self) -> Result<T, CallError> {
        serde_json::from_value(Value::Object(self.session.values().settings.clone()))
            .map_err(|error| CallError::new(code::INTERNAL, error.to_string()))
    }

    /// A secret the operator entered. Never put it in a message or a log.
    #[must_use]
    pub fn secret(&self, name: &str) -> Option<&str> {
        self.session.secret(name)
    }

    #[must_use]
    pub fn state_dir(&self) -> &Path {
        self.session.state_dir()
    }

    #[must_use]
    pub fn worker_threads(&self) -> u64 {
        self.session.values().worker_threads()
    }

    #[must_use]
    pub fn is_stopping(&self) -> bool {
        self.session.is_stopping()
    }

    /// Sleep, but wake early and return `true` when the plugin has to stop.
    #[must_use]
    pub fn wait_stopping(&self, timeout: Duration) -> bool {
        self.session.wait_stopping(timeout)
    }

    /// Call another plugin as this plugin itself, outside any host call. It
    /// cannot pass files, and is refused rather than queued.
    #[must_use]
    pub fn nested(&self, operation: &str) -> NestedCall<'_> {
        NestedCall::background(&self.session, operation)
    }

    /// Access to a host stream such as `site-ingress`, if it was granted.
    #[cfg(feature = "streams")]
    #[must_use]
    pub fn stream(&self, kind: &str) -> Option<crate::stream::StreamGrant> {
        let access = self.session.streams.as_ref()?;
        Some(crate::stream::StreamGrant::new(
            access.address.clone(),
            kind.to_owned(),
            access.tokens.get(kind)?.clone(),
        ))
    }
}
