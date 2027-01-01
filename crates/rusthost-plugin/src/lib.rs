//! The `RustHost` plugin protocol, and the SDK for writing plugins in Rust.
//!
//! | Feature | Adds |
//! | --- | --- |
//! | none | [`protocol`] messages and [`framing`] |
//! | `sdk` (default) | [`Plugin`] and everything a handler needs |
//! | `async` | Framing over Tokio streams |
//! | `streams` | Connecting to private host streams |

/// Compiles the examples of the guide.
#[cfg(all(doctest, feature = "sdk"))]
#[doc = include_str!("../README.md")]
mod readme {}

pub mod framing;
pub mod protocol;
#[cfg(feature = "sdk")]
mod sdk;
#[cfg(feature = "streams")]
pub mod stream;

#[cfg(feature = "sdk")]
pub use sdk::{
    Error, Plugin, Result,
    call::{Call, Input},
    nested::{NestedCall, NestedReply},
    service::Service,
};

/// Guest bindings for on-demand WebAssembly component plugins.
#[cfg(all(target_arch = "wasm32", target_os = "wasi"))]
pub mod component {
    wit_bindgen::generate!({
        path: "../../wit/plugin",
        world: "plugin",
        pub_export_macro: true,
    });
}
