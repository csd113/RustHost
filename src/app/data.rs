//! `app-data/<app-id>/`: what belongs to one application and outlives its code.

use std::{
    io,
    path::{Path, PathBuf},
};

use rusthost_package::{Version, app::AppFolder, id::PackageId, signature::PublisherKey};
use serde::{Deserialize, Serialize};

use super::limits::AppLimit;
use crate::{
    config::package::{Effective, Secrets, SettingsFile, parse_secrets, render_secrets},
    plugins::failure::{CONFLICT, Result, SETTINGS_INVALID, failed, refuse},
    storage::{files, layout, private_dir::restrict_to_owner},
};

const OWNER: &str = "owner.toml";
const SETTINGS: &str = "settings.toml";
const SECRETS: &str = "secrets.toml";
const MAX_BYTES: u64 = 1024 * 1024;

/// Whose data this is.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Owner {
    id: PackageId,
    version: Version,
    /// `None` for an unpacked or unsigned application.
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

    /// Whether an earlier activation left something here.
    pub fn exists(&self) -> bool {
        self.folder.join(OWNER).exists()
    }

    fn read(&self, name: &str) -> Result<Option<String>> {
        match files::read_bounded(&self.folder.join(name), MAX_BYTES) {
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
        files::Directory::open(&self.folder)
            .and_then(|folder| folder.write(name, text.as_bytes()))
            .map_err(failed(&format!("{name} of {} could not be saved", self.id)))
    }

    /// Whether this unpacked application may use the folder.
    ///
    /// # Errors
    /// Fails for data of a publisher: a folder of files cannot prove that it
    /// comes from them.
    pub fn check_owner(&self) -> Result<()> {
        let Some(text) = self.read(OWNER)? else {
            return Ok(());
        };
        let owner: Owner = toml::from_str(&text).map_err(failed("owner.toml is damaged"))?;
        if owner.id != self.id || owner.publisher.is_some() {
            return Err(refuse(
                CONFLICT,
                format!("app-data/{} belongs to another application", self.id),
            ));
        }
        Ok(())
    }

    /// Create the folder, or take over the one that is there.
    pub fn claim(&self, version: &Version) -> Result<()> {
        self.check_owner()?;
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
            publisher: None,
        };
        let text = toml::to_string(&owner).map_err(failed("owner.toml could not be written"))?;
        if self.read(OWNER)?.as_ref() == Some(&text) {
            return Ok(());
        }
        self.write(OWNER, &text)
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

    pub fn save_settings(
        &self,
        folder: &AppFolder,
        settings: &SettingsFile<AppLimit>,
    ) -> Result<()> {
        self.write(SETTINGS, &settings.render(folder))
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

    pub fn save_secrets(&self, secrets: &Secrets) -> Result<()> {
        self.write(SECRETS, &render_secrets(secrets))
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
