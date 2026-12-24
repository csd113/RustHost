//! The built-in onion service, run in-process by Arti.
//!
//! [`serve`] bootstraps a Tor client, launches the service and relays each
//! incoming stream to the loopback ingress listener. If the stream of requests
//! ends it reconnects with exponential backoff; if bootstrap fails it stops and
//! reports why, leaving every other service running.
//!
//! The onion identity lives in `runtime/tor/arti_state` and survives restarts.

mod relay;
mod session;

pub use session::serve;
