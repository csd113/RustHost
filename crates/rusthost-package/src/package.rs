//! A package file of either kind.

use std::path::Path;

use crate::{
    app::AppPackage,
    container::{ContainerLimits, Contents, Work},
    manifest::app::APP_MANIFEST,
    plugin::PluginPackage,
    problem::{Error, Problems},
    signature::PublisherKey,
};

/// The manifest inside tells which kind it is, and never the name of the file.
pub enum Package {
    App(Box<AppPackage>),
    Plugin(Box<PluginPackage>),
}

impl Package {
    /// Open and check a package, with the limits for its kind.
    ///
    /// # Errors
    /// Lists every problem that could be found, or returns an I/O error.
    pub fn open(
        path: &Path,
        app: &ContainerLimits,
        plugin: &ContainerLimits,
        work: &mut Work<'_>,
    ) -> Result<Self, Error> {
        Self::read(|limits| Contents::open(path, limits), app, plugin, work)
    }

    pub(crate) fn read(
        read: impl Fn(&ContainerLimits) -> Result<Contents, Error>,
        app: &ContainerLimits,
        plugin: &ContainerLimits,
        work: &mut Work<'_>,
    ) -> Result<Self, Error> {
        let larger = if app.compressed > plugin.compressed {
            app
        } else {
            plugin
        };
        let contents = read(larger)?;
        let is_app = contents.contains(APP_MANIFEST);
        let selected = |limits: &ContainerLimits| {
            if limits == larger {
                Ok(contents)
            } else {
                read(limits)
            }
        };
        if is_app {
            let contents = selected(app)?;
            if !contents.is_archive() {
                return Err(Problems::one("archive-structure", "archive", "is a folder").into());
            }
            work.expect(contents.payload_size());
            AppPackage::check(contents, work).map(|package| Self::App(Box::new(package)))
        } else {
            PluginPackage::check(selected(plugin)?, work)
                .map(|package| Self::Plugin(Box::new(package)))
        }
    }

    #[must_use]
    pub fn digest(&self) -> String {
        match self {
            Self::App(package) => package.digest(),
            Self::Plugin(package) => package.digest(),
        }
    }

    /// The bytes a signature covers.
    #[must_use]
    pub fn signed_bytes(&self) -> &[u8] {
        match self {
            Self::App(package) => package.signed_bytes(),
            Self::Plugin(package) => package.signed_bytes(),
        }
    }

    /// Check that `key` signed this exact package.
    ///
    /// # Errors
    /// Fails if the package is unsigned or signed differently.
    pub fn verify_signature(&self, key: &PublisherKey) -> Result<(), Problems> {
        match self {
            Self::App(package) => package.verify_signature(key),
            Self::Plugin(package) => package.verify_signature(key),
        }
    }

    /// Write the package into the new folder `folder`.
    ///
    /// # Errors
    /// Fails on any difference from `package.sums` or any I/O error.
    pub fn unpack(&self, folder: &Path) -> Result<(), Error> {
        match self {
            Self::App(package) => package.unpack(folder, &mut Work::unwatched()),
            Self::Plugin(package) => package.unpack(folder),
        }
    }
}
