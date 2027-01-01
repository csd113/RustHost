//! `app-data/<app-id>/`: what belongs to one application and outlives its code.

use std::{
    io,
    path::{Path, PathBuf},
};

use rusthost_package::{Version, app::AppFolder, id::PackageId, signature::PublisherKey};
use serde::{Deserialize, Serialize};

use super::{limits::AppLimit, record::Approved};
use crate::{
    host::config::package::{
        Effective, MAX_FILE_BYTES, SECRETS_FILE as SECRETS, SETTINGS_FILE as SETTINGS, Secrets,
        SettingsFile, SettingsText, parse_secrets,
    },
    platform::storage::{files, layout, private_dir::restrict_to_owner},
    plugins::failure::{CONFLICT, Result, SETTINGS_INVALID, failed, refuse},
};

const OWNER: &str = "owner.toml";

/// Whose data this is.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Owner {
    id: PackageId,
    pub(super) version: Version,
    /// `None` for an unpacked folder or an unsigned package.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    publisher: Option<PublisherKey>,
}

pub struct AppData {
    id: PackageId,
    pub folder: PathBuf,
}

impl AppData {
    pub fn new(data_dir: &Path, id: &PackageId) -> Self {
        Self {
            id: id.clone(),
            folder: layout::app_data(data_dir, id.as_str()),
        }
    }

    fn check_path(&self, name: &str) -> Result<()> {
        let check = || {
            files::check_dirs(&self.folder, 2)?;
            files::check_private_file(&self.folder.join(name))
        };
        check().map_err(failed("Unsafe application data path"))
    }

    fn read(&self, name: &str) -> Result<Option<String>> {
        self.check_path(name)?;
        match files::read_bounded(&self.folder.join(name), MAX_FILE_BYTES) {
            Ok(bytes) => String::from_utf8(bytes)
                .map(Some)
                .map_err(failed(&format!("{name} of {} is not text", self.id))),
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(error) => Err(failed(&format!("{name} of {} could not be read", self.id))(
                error,
            )),
        }
    }

    fn write(&self, name: &str, text: &str) -> Result<()> {
        self.check_path(name)?;
        files::Directory::open(&self.folder)
            .and_then(|folder| folder.write(name, text.as_bytes()))
            .map_err(failed(&format!("{name} of {} could not be saved", self.id)))
    }

    /// Whether an application of `publisher` may use the folder.
    ///
    /// # Errors
    /// Fails for data of anybody else. Without a signature, nothing can prove
    /// that an application comes from the publisher of the data.
    pub(super) fn check_owner(&self, publisher: Option<&PublisherKey>) -> Result<Option<Owner>> {
        let owner = self.retained()?;
        if owner
            .as_ref()
            .is_some_and(|owner| owner.publisher.as_ref() != publisher)
        {
            return Err(refuse(
                CONFLICT,
                format!(
                    "app-data/{} belongs to an application of another publisher. Only a package with \
                     their signature can use it",
                    self.id
                ),
            ));
        }
        Ok(owner)
    }

    /// Missing ownership is safe only before anything has been stored here.
    fn retained(&self) -> Result<Option<Owner>> {
        if let Some(text) = self.owner()? {
            let owner: Owner = toml::from_str(&text).map_err(failed("owner.toml is damaged"))?;
            if owner.id != self.id {
                return Err(refuse(CONFLICT, "owner.toml names a different application"));
            }
            return Ok(Some(owner));
        }
        match std::fs::read_dir(&self.folder) {
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(error) => Err(failed("The application data folder is unreadable")(error)),
            Ok(mut entries) => {
                if entries.next().is_some() {
                    return Err(refuse(
                        CONFLICT,
                        format!(
                            "app-data/{} contains data without owner.toml. Restore the matching ownership record first",
                            self.id
                        ),
                    ));
                }
                Ok(None)
            }
        }
    }

    /// Do not adopt a different installation, even a matching one that
    /// appeared after an operator was told this was a fresh install.
    pub(super) fn recheck(&self, expected: Option<&Owner>) -> Result<()> {
        if self.retained()?.as_ref() != expected {
            return Err(refuse(
                CONFLICT,
                "application data ownership changed after preview",
            ));
        }
        Ok(())
    }

    pub(super) fn last_version(&self) -> Result<Option<Version>> {
        Ok(self.retained()?.map(|owner| owner.version))
    }

    pub fn has_settings(&self) -> bool {
        self.folder.join(SETTINGS).exists()
    }

    pub fn has_secrets(&self) -> bool {
        self.folder.join(SECRETS).exists()
    }

    /// The text of `owner.toml`, for [`Self::restore_owner`].
    pub fn owner(&self) -> Result<Option<String>> {
        self.read(OWNER)
    }

    // Undo of a first installation can be interrupted after removing the
    // owner. Only the empty upload directories are safe to encounter here.
    fn empty_uploads(&self) -> io::Result<bool> {
        let uploads = self.folder.join(super::files::FOLDER);
        let incoming = uploads.join(super::files::INCOMING);
        for (dir, child) in [
            (&self.folder, Some(&uploads)),
            (&uploads, Some(&incoming)),
            (&incoming, None),
        ] {
            if !files::check_dir(dir)? {
                break;
            }
            for entry in std::fs::read_dir(dir)? {
                if Some(&entry?.path()) != child {
                    return Ok(false);
                }
            }
        }
        Ok(true)
    }

    pub(super) fn check_restore(
        &self,
        text: Option<&str>,
        old: Option<&PublisherKey>,
        next: &Approved,
    ) -> Result<()> {
        let previous: Option<Owner> = text
            .map(toml::from_str)
            .transpose()
            .map_err(failed("The journal owner is damaged"))?;
        if previous.is_none()
            && self.owner()?.is_none()
            && self
                .empty_uploads()
                .map_err(failed("Cannot inspect the upload folders"))?
        {
            return Ok(());
        }
        let current = self.retained()?;
        if previous
            .as_ref()
            .is_some_and(|owner| owner.id != self.id || owner.publisher.as_ref() != old)
            || (current != previous
                && !current.as_ref().is_some_and(|owner| {
                    owner.version == next.version && owner.publisher.as_ref() == next.publisher()
                }))
        {
            return Err(refuse(
                CONFLICT,
                "the owner is inconsistent with the application journal",
            ));
        }
        Ok(())
    }

    /// Undo [`Self::claim`]. A folder in which nothing else is left goes, too.
    pub fn restore_owner(&self, text: Option<&str>) -> Result<()> {
        if let Some(text) = text {
            return self.write(OWNER, text);
        }
        let clean = || {
            let uploads = self.folder.join(super::files::FOLDER);
            if files::check_dir(&uploads)? {
                let incoming = uploads.join(super::files::INCOMING);
                if files::check_dir(&incoming)? {
                    std::fs::remove_dir(incoming)?;
                }
                std::fs::remove_dir(uploads)?;
            }
            // Keep ownership if anything else remains. No recursive deletion.
            for entry in std::fs::read_dir(&self.folder)? {
                if entry?.file_name() != OWNER {
                    return Err(io::Error::other(
                        "unexpected data remains after installation",
                    ));
                }
            }
            files::remove(&self.folder.join(OWNER))?;
            std::fs::remove_dir(&self.folder)
        };
        clean().map_err(failed("The empty application folders could not be removed"))
    }

    /// Create the folder, or take over the one that is there.
    pub(super) fn claim(
        &self,
        expected: Option<&Owner>,
        version: &Version,
        publisher: Option<&PublisherKey>,
    ) -> Result<Owner> {
        self.recheck(expected)?;
        if let Some(key) = expected.and_then(|owner| owner.publisher.as_ref())
            && Some(key) != publisher
        {
            return Err(refuse(
                CONFLICT,
                "the signed owner of application data cannot be replaced",
            ));
        }
        let create = || {
            files::create_dir_all(&self.folder)?;
            if let Some(all) = self.folder.parent() {
                restrict_to_owner(all)?;
            }
            restrict_to_owner(&self.folder)
        };
        create().map_err(failed("The application's data folder could not be created"))?;
        let owner = Owner {
            id: self.id.clone(),
            version: version.clone(),
            publisher: publisher.cloned(),
        };
        let text = toml::to_string(&owner).map_err(failed("owner.toml could not be written"))?;
        self.recheck(expected)?;
        if expected.is_none() {
            files::publish_new(&self.folder.join(OWNER), text.as_bytes())
                .map_err(failed("owner.toml could not be created"))?;
        } else if expected != Some(&owner) {
            self.write(OWNER, &text)?;
        }
        self.recheck(Some(&owner))?;
        Ok(owner)
    }

    pub fn settings(&self) -> Result<SettingsFile<AppLimit>> {
        self.read(SETTINGS)?.map_or_else(
            || Ok(SettingsFile::default()),
            |text| {
                SettingsFile::parse(&text).map_err(|problem| {
                    refuse(
                        SETTINGS_INVALID,
                        format!("settings.toml of {}: {problem}", self.id),
                    )
                })
            },
        )
    }

    pub fn save_settings(&self, file: &SettingsText) -> Result<()> {
        self.write(file.name, &file.text)
    }

    pub fn secrets(&self) -> Result<Secrets> {
        self.read(SECRETS)?.map_or_else(
            || Ok(Secrets::new()),
            |text| {
                parse_secrets(&text).map_err(|problem| {
                    refuse(
                        SETTINGS_INVALID,
                        format!("secrets.toml of {} {problem}", self.id),
                    )
                })
            },
        )
    }

    /// The values the application runs with.
    ///
    /// # Errors
    /// Names every value that is wrong or missing.
    pub fn values(&self, folder: &AppFolder) -> Result<Effective<AppLimit>> {
        let (settings, secrets) = (self.settings()?, self.secrets()?);
        let problems = settings.problems(folder, &secrets);
        if problems.is_empty() {
            return Ok(settings.effective(folder, &secrets));
        }
        let problems: Vec<String> = problems
            .iter()
            .map(|problem| format!("{} {}", problem.key, problem.message))
            .collect();
        Err(refuse(
            SETTINGS_INVALID,
            format!("settings of {}: {}", self.id, problems.join("; ")),
        ))
    }
}
