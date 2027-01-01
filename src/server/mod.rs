//! The HTTP/1.1 static server: listeners, admission and request handling.

// Require checked arithmetic and explicit handling of fallible operations on
// the wire and in listener supervision.
#![deny(clippy::arithmetic_side_effects, clippy::let_underscore_must_use)]

pub mod admission;
mod fallback;
pub mod handler;
pub mod listeners;
pub mod mime;
pub mod plan;
pub mod redirect;
pub mod site;
pub mod tls;

pub fn cookies(headers: &hyper::HeaderMap) -> impl Iterator<Item = (&str, &str)> {
    headers
        .get_all(hyper::header::COOKIE)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|value| value.split(';'))
        .filter_map(|pair| pair.trim().split_once('='))
}
