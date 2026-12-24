//! The configured favicon and the one route it answers.

use std::{
    io,
    path::{Path, PathBuf},
    sync::Arc,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FaviconKind {
    Ico,
    Png,
    Svg,
}

impl FaviconKind {
    pub fn from_route(path: &str) -> Option<Self> {
        [Self::Ico, Self::Png, Self::Svg]
            .into_iter()
            .find(|kind| kind.route() == path)
    }

    pub fn from_extension(path: &Path) -> Option<Self> {
        match path.extension()?.to_str()?.to_ascii_lowercase().as_str() {
            "ico" => Some(Self::Ico),
            "png" => Some(Self::Png),
            "svg" => Some(Self::Svg),
            _ => None,
        }
    }

    /// The only request path that serves this kind of icon.
    pub const fn route(self) -> &'static str {
        match self {
            Self::Ico => "/favicon.ico",
            Self::Png => "/favicon.png",
            Self::Svg => "/favicon.svg",
        }
    }
}

pub enum FaviconResolution {
    File(PathBuf),
    NotFound,
    Forbidden,
}

#[derive(Clone, Debug)]
pub struct FaviconConfig {
    pub path: PathBuf,
    pub site_root: Arc<Path>,
    pub enable_png: bool,
}

impl FaviconConfig {
    /// Find the file answering a request for `kind`. Blocking.
    pub fn resolve(&self, kind: FaviconKind) -> FaviconResolution {
        if kind == FaviconKind::Png && !self.enable_png {
            return FaviconResolution::NotFound;
        }
        let resolved = match self.path.canonicalize() {
            Ok(path) => path,
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                return FaviconResolution::NotFound;
            }
            Err(_) => return FaviconResolution::Forbidden,
        };
        match FaviconKind::from_extension(&resolved) {
            Some(actual) if actual == kind => {}
            Some(_) => return FaviconResolution::NotFound,
            None => return FaviconResolution::Forbidden,
        }
        if resolved.starts_with(&self.site_root) && resolved.is_file() {
            FaviconResolution::File(resolved)
        } else {
            FaviconResolution::Forbidden
        }
    }
}
