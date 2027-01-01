//! Operator-supplied 404 and 503 pages, loaded once per site generation.

use std::{fmt, io, path::Path};

use bytes::Bytes;
use hyper::StatusCode;

use crate::platform::storage::files;

const MAX_BYTES: u64 = 64 * 1024;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CustomErrorPage {
    pub status: StatusCode,
    pub body: Bytes,
}

/// Why a configured page cannot be used.
#[derive(Debug)]
pub enum ErrorPageProblem {
    Missing,
    OutsideSite,
    NotAFile,
    TooLarge(u64),
    Unreadable(io::Error),
}

impl fmt::Display for ErrorPageProblem {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Missing => f.write_str("the file does not exist"),
            Self::OutsideSite => {
                f.write_str("it resolves outside the public site or to a dropped package")
            }
            Self::NotAFile => f.write_str("it is not a regular file"),
            Self::TooLarge(bytes) => {
                write!(f, "it is {bytes} bytes and the limit is {MAX_BYTES}")
            }
            Self::Unreadable(error) => write!(f, "it cannot be read: {error}"),
        }
    }
}

impl From<io::Error> for ErrorPageProblem {
    fn from(error: io::Error) -> Self {
        if error.kind() == io::ErrorKind::NotFound {
            Self::Missing
        } else {
            Self::Unreadable(error)
        }
    }
}

/// Load `relative` below an already canonical site root. Blocking.
///
/// Startup, reload and Doctor share this, so Doctor reports exactly what would
/// stop a site generation from being published.
///
/// # Errors
/// Returns the first reason the page cannot be served.
pub fn load(
    root: &Path,
    relative: &str,
    status: StatusCode,
) -> Result<CustomErrorPage, ErrorPageProblem> {
    let resolved = root.join(relative).canonicalize()?;
    if !super::is_public_path(&resolved, root) {
        return Err(ErrorPageProblem::OutsideSite);
    }
    let metadata = resolved.metadata()?;
    if !metadata.is_file() {
        return Err(ErrorPageProblem::NotAFile);
    }
    if metadata.len() > MAX_BYTES {
        return Err(ErrorPageProblem::TooLarge(metadata.len()));
    }
    Ok(CustomErrorPage {
        status,
        body: Bytes::from(files::read_bounded(&resolved, MAX_BYTES)?),
    })
}
