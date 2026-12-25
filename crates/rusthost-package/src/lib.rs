//! Package files, manifests, schemas and signatures for `RustHost`.
//!
//! The server and `rusthost-pack` use the same code, so a package that the
//! tool accepts is judged by the same rules when it is installed.
//!
//! | Feature | Adds |
//! | --- | --- |
//! | none | [`manifest`], [`schema`], [`id`], [`units`] and [`problem`] |
//! | `container` | Reading, checking and unpacking packages, building unsigned application packages, and catalogues |
//! | `pack` | Building plugins and signing, and the `rusthost-pack` command |

pub mod id;
pub mod manifest;
pub mod problem;
pub mod schema;
pub mod units;

#[cfg(feature = "container")]
pub mod app;
#[cfg(feature = "container")]
pub mod catalogue;
#[cfg(feature = "container")]
pub mod container;
#[cfg(feature = "container")]
pub mod package;
#[cfg(feature = "container")]
pub mod plugin;
#[cfg(feature = "container")]
pub mod signature;
#[cfg(feature = "container")]
mod target;

#[cfg(feature = "pack")]
pub mod pack;

pub use problem::{Error, Problem, Problems};
pub use semver::{Version, VersionReq};

/// The version of the container, the manifests and the catalogue.
pub const FORMAT: i64 = 1;

/// Largest manifest or schema file.
pub const MAX_MANIFEST_BYTES: u64 = 1024 * 1024;
