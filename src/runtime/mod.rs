//! # Runtime Module
//! Owns the application lifecycle, shared state, and top-level event
//! dispatch.  Sub-modules:
//!
//! - [`state`]     — [`state::AppState`], [`state::TorStatus`] and [`state::ConsoleMode`]
//! - [`lifecycle`] — first-run setup and normal startup sequence
//! - [`events`]    — key-event dispatch (H / R / T / O / L / Q)

pub use crate::platform::browser::open_browser;

pub mod events;
pub mod lifecycle;
pub(crate) mod service_status;
#[deny(clippy::let_underscore_must_use)]
pub(crate) mod shutdown;
#[deny(clippy::let_underscore_must_use)]
pub(crate) mod site_reload;
pub mod state;

use std::path::{Path, PathBuf};

pub(crate) async fn open_local_site(state: &service_status::RuntimeState) {
    let url = {
        let state = state.status().await;
        state.public_http.bound_addr().map_or_else(
            || {
                state.https.bound_addr().map(|address| {
                    crate::console::ui::local_https_url(address.ip(), address.port())
                })
            },
            |address| {
                Some(crate::console::ui::local_http_url(
                    address.ip(),
                    address.port(),
                ))
            },
        )
    };
    if let Some(url) = url {
        open_browser(&url);
    }
}

/// Return the runtime-owned directory root inside a data directory.
///
/// The generated on-disk layout keeps user content at `site/` and all
/// RustHost-managed state under `runtime/`.
#[must_use]
pub fn runtime_root(data_dir: &Path) -> PathBuf {
    data_dir.join("runtime")
}
