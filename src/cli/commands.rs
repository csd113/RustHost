//! `admin`, `app`, `plugin`, `tor`, `source`, `package` and `job`: words to actions.
//!
//! Unknown words and options are refused, never ignored.

use std::{collections::BTreeSet, path::PathBuf, str::FromStr};

use rusthost::{
    lifecycle::CliArgs,
    management::{
        AppPackageRequest, CallRequest, ChangeKind, Consent, InputFile, PrepareRequest, Request,
        SettingChange, Wanted, tor_install_request,
    },
};
use rusthost_package::{
    id::PackageId, manifest::HostCapability, plugin::EXTENSION, signature::PublisherKey,
};

use super::args::ArgError;

/// A management command with everything it needs.
pub enum Command {
    /// Neither needs a running instance or changes anything of one.
    Inspect(PathBuf),
    Build {
        folder: PathBuf,
        out: PathBuf,
    },
    /// Ask and show the answer.
    Ask(Request),
    /// Ask only after a confirmation.
    Confirm(Request, String),
    Install(Install),
    /// Enabled plugins to look for newer versions of; all if empty.
    Update(Vec<PackageId>, Install),
    Disable(PackageId),
    Remove(PackageId),
    /// Accept a new key for a source, after showing it next to the old one.
    ChangeKey(String, PublisherKey),
    /// The value is read from standard input.
    SetSecret(PackageId, String),
    /// Close the site, show what the application asks for, and approve it.
    ApproveApp(Optional),
    /// Check a package, show what it asks for, and install it.
    InstallApp(AppPackageRequest, Optional),
    /// Take the code away. Asks for the administrator password.
    RemoveApp(PackageId),
    /// Asks for the ID and the administrator password.
    DeleteAppData(PackageId),
    /// `publish_files` was given in advance.
    CancelApp {
        publish_files: bool,
    },
    SetAppSecret(String),
    /// Name of the administrator. The password is read from standard input.
    SetLogin(String),
}

/// Answers about the optional parts of an application.
#[derive(Default)]
pub struct Optional {
    pub without: Vec<String>,
    /// Allow what was declined for the installed version.
    pub with: Vec<String>,
}

/// Choices for an installation or update.
#[derive(Default)]
pub struct Install {
    pub request: PrepareRequest,
    pub without: BTreeSet<HostCapability>,
    /// Given in advance.
    pub accept: BTreeSet<Consent>,
    pub no_enable: bool,
}

pub struct Parsed {
    pub command: Command,
    /// Skip questions that a yes would answer.
    pub yes: bool,
    pub json: bool,
}

/// Words that start a management command.
pub fn is_command(word: &str) -> bool {
    matches!(
        word,
        "admin" | "app" | "plugin" | "tor" | "source" | "package" | "job"
    )
}

/// The words after a command, sorted by kind.
struct Words {
    name: String,
    positional: std::vec::IntoIter<String>,
    options: Vec<(String, String)>,
    flags: Vec<String>,
}

const VALUE_OPTIONS: &[&str] = &[
    "--args",
    "--config",
    "--data-dir",
    "--input",
    "--key",
    "--name",
    "--out",
    "--reset",
    "--set",
    "--source",
    "--trust-key",
    "--with",
    "--without",
];
const FLAGS: &[&str] = &[
    "--check",
    "--clear",
    "--downgrade",
    "--json",
    "--no-enable",
    "--publish-files",
    "--reset-all",
    "--reuse-data",
    "--trust-unverified",
    "--yes",
];

/// The options that answer a particular question in advance.
pub const CONSENTS: [(&str, Consent); 3] = [
    ("--trust-unverified", Consent::Unverified),
    ("--reuse-data", Consent::ReuseData),
    ("--downgrade", Consent::Downgrade),
];

fn unknown(what: &str) -> ArgError {
    ArgError::Unrecognised(format!(
        "{what}\n       Run with --help for usage information."
    ))
}

fn parsed<T: FromStr>(what: &str, text: &str) -> Result<T, ArgError>
where
    T::Err: std::fmt::Display,
{
    text.parse()
        .map_err(|error| ArgError::InvalidValue(format!("{what} '{text}': {error}")))
}

impl Words {
    fn split(group: &str, mut args: impl Iterator<Item = String>) -> Result<Self, ArgError> {
        let mut words = Self {
            name: String::new(),
            positional: Vec::new().into_iter(),
            options: Vec::new(),
            flags: Vec::new(),
        };
        let mut positional = Vec::new();
        while let Some(word) = args.next() {
            if word == "--" {
                positional.extend(args);
                break;
            }
            if !word.starts_with("--") {
                positional.push(word);
                continue;
            }
            let (option, inline) = match word.split_once('=') {
                Some((option, value)) => (option.to_owned(), Some(value.to_owned())),
                None => (word, None),
            };
            if VALUE_OPTIONS.contains(&option.as_str()) {
                let value = inline.or_else(|| args.next()).ok_or_else(|| {
                    ArgError::MissingValue(format!("{option} requires an argument"))
                })?;
                words.options.push((option, value));
            } else if FLAGS.contains(&option.as_str()) && inline.is_none() {
                words.flags.push(option);
            } else {
                return Err(unknown(&format!("unrecognised option '{option}'")));
            }
        }
        let mut positional = positional.into_iter();
        let action = positional
            .next()
            .ok_or_else(|| unknown(&format!("'{group}' needs an action")))?;
        words.name = format!("{group} {action}");
        words.positional = positional;
        Ok(words)
    }

    fn next(&mut self, what: &str) -> Result<String, ArgError> {
        self.positional
            .next()
            .ok_or_else(|| ArgError::MissingValue(format!("'{}' needs {what}", self.name)))
    }

    fn id(&mut self) -> Result<PackageId, ArgError> {
        parsed("plugin ID", &self.next("a plugin ID")?)
    }

    fn app_id(&mut self) -> Result<PackageId, ArgError> {
        parsed("application ID", &self.next("the ID of the application")?)
    }

    fn number(&mut self) -> Result<u64, ArgError> {
        parsed("job number", &self.next("a job number")?)
    }

    fn flag(&mut self, name: &str) -> bool {
        let before = self.flags.len();
        self.flags.retain(|flag| flag != name);
        self.flags.len() < before
    }

    /// Every value of an option that may be repeated.
    fn all(&mut self, name: &str) -> Vec<String> {
        let mut values = Vec::new();
        self.options.retain(|(option, value)| {
            if option == name {
                values.push(value.clone());
            }
            option != name
        });
        values
    }

    fn one(&mut self, name: &str) -> Result<Option<String>, ArgError> {
        let mut values = self.all(name);
        if values.len() > 1 {
            return Err(ArgError::Duplicate(format!(
                "{name} specified more than once"
            )));
        }
        Ok(values.pop())
    }

    fn required(&mut self, name: &str) -> Result<String, ArgError> {
        self.one(name)?
            .ok_or_else(|| ArgError::MissingValue(format!("'{}' needs {name}", self.name)))
    }

    /// Whatever is left does not belong to this command.
    fn finish(mut self) -> Result<(), ArgError> {
        let extra = self
            .positional
            .next()
            .or_else(|| self.flags.pop())
            .or_else(|| self.options.pop().map(|(option, _)| option));
        extra.map_or(Ok(()), |extra| {
            Err(unknown(&format!(
                "'{}' does not accept '{extra}'",
                self.name
            )))
        })
    }
}

/// Parse everything after the first word of a command.
///
/// # Errors
/// Names the word that is missing or not understood.
pub fn parse(
    group: &str,
    args: impl Iterator<Item = String>,
    paths: &mut CliArgs,
) -> Result<Parsed, ArgError> {
    let mut words = Words::split(group, args)?;
    if let Some(path) = words.one("--data-dir")? {
        paths.data_dir = Some(path.into());
    }
    if let Some(path) = words.one("--config")? {
        paths.config_path = Some(path.into());
    }
    let (yes, json) = (words.flag("--yes"), words.flag("--json"));
    let command = command(&mut words)?;
    words.finish()?;
    Ok(Parsed { command, yes, json })
}

fn command(words: &mut Words) -> Result<Command, ArgError> {
    let name = words.name.clone();
    let request = match name.as_str() {
        "package inspect" | "package validate" => {
            let path = words.next("a package file or the folder of an application")?;
            return Ok(Command::Inspect(path.into()));
        }
        "package build" => {
            return Ok(Command::Build {
                folder: words.next("the folder of an application")?.into(),
                out: words.one("--out")?.unwrap_or_else(|| ".".to_owned()).into(),
            });
        }
        "plugin list" => Request::Plugins,
        "plugin show" => Request::Plugin(words.id()?),
        "plugin available" => Request::Available,
        "plugin install" => return install(words).map(Command::Install),
        "plugin update" => {
            let mut ids = Vec::new();
            for id in words.positional.by_ref() {
                ids.push(parsed("plugin ID", &id)?);
            }
            return Ok(Command::Update(ids, choices(words)?));
        }
        "plugin check-updates" => Request::CheckUpdates {
            source: words.one("--source")?,
        },
        "plugin enable" => Request::Enable(words.id()?),
        "plugin disable" => return words.id().map(Command::Disable),
        "plugin restart" => Request::Restart(words.id()?),
        "plugin remove" => return words.id().map(Command::Remove),
        "plugin delete-data" => {
            let id = words.id()?;
            let question =
                format!("Delete the settings, secrets and state of {id}? This cannot be undone.");
            return Ok(Command::Confirm(Request::DeleteData(id), question));
        }
        "plugin settings" => settings(words)?,
        "plugin secret" => {
            let (id, name) = (words.id()?, words.next("the name of a secret")?);
            if !words.flag("--clear") {
                return Ok(Command::SetSecret(id, name));
            }
            Request::SetSecret {
                id,
                name,
                value: None,
            }
        }
        "plugin call" => call(words)?,
        "plugin monitor" => {
            let id = words.id()?;
            let enabled = match words.next("on or off")?.as_str() {
                "on" => true,
                "off" => false,
                other => return Err(unknown(&format!("use on or off, not '{other}'"))),
            };
            Request::Monitor { id, enabled }
        }
        "plugin usage" => Request::Usage(words.id()?),
        "plugin report" => Request::Report(words.id()?),
        _ if name.starts_with("app ") => return app(words),
        _ if name.starts_with("admin ") => return admin(words),
        "tor status" => Request::Tor,
        "tor install" => return install_tor(words).map(Command::Install),
        "source list" => Request::Sources,
        "source add" => {
            let location = words.next("owner/repo or the address of a catalogue")?;
            let key: PublisherKey = parsed("public key", &words.required("--key")?)?;
            let question = format!(
                "Trust plugins from {location} that are signed with this key?\n  {key}\n\
                 Compare the key with one you got from the publisher directly."
            );
            let request = Request::AddSource {
                name: words.one("--name")?,
                location,
                key,
            };
            return Ok(Command::Confirm(request, question));
        }
        "source remove" => Request::RemoveSource(words.next("the name of a source")?),
        "source change-key" => {
            let name = words.next("the name of a source")?;
            let key = parsed("public key", &words.required("--key")?)?;
            return Ok(Command::ChangeKey(name, key));
        }
        "source revoke-key" => {
            let key = parsed("public key", &words.next("a public key")?)?;
            let question = format!(
                "Never accept anything signed with this key again? Installed plugins keep \
                 running.\n  {key}"
            );
            return Ok(Command::Confirm(Request::RevokeKey(key), question));
        }
        "job list" => Request::Jobs,
        "job cancel" => Request::CancelJob(words.number()?),
        "job retry" => Request::RetryJob(words.number()?),
        _ => return Err(unknown(&format!("unrecognised command '{name}'"))),
    };
    Ok(Command::Ask(request))
}

fn admin(words: &mut Words) -> Result<Command, ArgError> {
    match words.name.as_str() {
        "admin status" => Ok(Command::Ask(Request::Admin)),
        "admin set-login" => words.next("a username").map(Command::SetLogin),
        "admin reset-login" => {
            let question = "Return to username admin and password admin, and sign everybody out? \
                            They work on this computer only."
                .to_owned();
            Ok(Command::Confirm(Request::ResetLogin, question))
        }
        name => Err(unknown(&format!("unrecognised command '{name}'"))),
    }
}

fn app(words: &mut Words) -> Result<Command, ArgError> {
    Ok(Command::Ask(match words.name.as_str() {
        "app status" => Request::App,
        "app approve" => return Ok(Command::ApproveApp(optional(words))),
        "app install" => return app_package(words, ChangeKind::Install),
        "app update" => return app_package(words, ChangeKind::Update),
        "app downgrade" => return app_package(words, ChangeKind::Downgrade),
        "app remove" => return words.app_id().map(Command::RemoveApp),
        "app kept-data" => Request::KeptAppData,
        "app delete-data" => return words.app_id().map(Command::DeleteAppData),
        "app cancel" => {
            return Ok(Command::CancelApp {
                publish_files: words.flag("--publish-files"),
            });
        }
        "app settings" => app_settings(words)?,
        "app secret" => {
            let name = words.next("the name of a secret")?;
            if !words.flag("--clear") {
                return Ok(Command::SetAppSecret(name));
            }
            Request::SetAppSecret { name, value: None }
        }
        name => return Err(unknown(&format!("unrecognised command '{name}'"))),
    }))
}

fn optional(words: &mut Words) -> Optional {
    Optional {
        without: words.all("--without"),
        with: words.all("--with"),
    }
}

fn app_package(words: &mut Words, kind: ChangeKind) -> Result<Command, ArgError> {
    let request = AppPackageRequest {
        file: absolute(&words.next("a package file")?)?,
        kind,
        trust_key: words
            .one("--trust-key")?
            .map(|key| parsed("public key", &key))
            .transpose()?,
    };
    Ok(Command::InstallApp(request, optional(words)))
}

/// A running instance has another working directory.
fn absolute(path: &str) -> Result<PathBuf, ArgError> {
    std::path::absolute(path)
        .map_err(|error| ArgError::BadPath(format!("'{path}' is not a usable path: {error}")))
}

fn choices(words: &mut Words) -> Result<Install, ArgError> {
    let mut choices = Install::default();
    // An update never goes back, so it does not take --downgrade.
    for (option, consent) in CONSENTS {
        let is_allowed = consent != Consent::Downgrade || words.name == "plugin install";
        if is_allowed && words.flag(option) {
            choices.accept.insert(consent);
        }
    }
    for id in words.all("--with") {
        choices.request.with.insert(parsed("plugin ID", &id)?);
    }
    for capability in words.all("--without") {
        choices.without.insert(parsed("host service", &capability)?);
    }
    choices.request.trust_key = words
        .one("--trust-key")?
        .map(|key| parsed("public key", &key))
        .transpose()?;
    Ok(choices)
}

fn install(words: &mut Words) -> Result<Install, ArgError> {
    let mut install = choices(words)?;
    install.no_enable = words.flag("--no-enable");
    let source = words.one("--source")?;
    let mut target = words.next("a package file or a plugin ID")?;
    loop {
        let is_file = target
            .rsplit_once('.')
            .is_some_and(|(_, extension)| extension.eq_ignore_ascii_case(EXTENSION))
            || target.contains(['/', '\\']);
        install.request.wanted.push(if is_file {
            Wanted::File(absolute(&target)?)
        } else {
            // `id` or `id@version`.
            let (id, version) = match target.split_once('@') {
                Some((id, version)) => (id, Some(parsed("version", version)?)),
                None => (target.as_str(), None),
            };
            Wanted::Plugin {
                id: parsed("plugin ID", id)?,
                version,
                source: source.clone(),
            }
        });
        match words.positional.next() {
            Some(next) => target = next,
            None => return Ok(install),
        }
    }
}

fn install_tor(words: &mut Words) -> Result<Install, ArgError> {
    let mut install = choices(words)?;
    install.no_enable = words.flag("--no-enable");
    let request =
        tor_install_request().map_err(|error| ArgError::InvalidValue(error.to_string()))?;
    install.request.wanted = request.wanted;
    install.request.refresh = request.refresh;
    Ok(install)
}

/// The changes a command asks for, and whether to check them only.
fn setting_changes(words: &mut Words) -> Result<(Vec<SettingChange>, bool), ArgError> {
    let mut changes = Vec::new();
    // First, so that it can be combined with new values.
    if words.flag("--reset-all") {
        changes.push(SettingChange::ResetAll);
    }
    for key in words.all("--reset") {
        changes.push(SettingChange::Reset { key });
    }
    for change in words.all("--set") {
        let (key, value) = change.split_once('=').ok_or_else(|| {
            ArgError::InvalidValue(format!("write --set key=value, not '{change}'"))
        })?;
        changes.push(SettingChange::Set {
            key: key.to_owned(),
            value: value.to_owned(),
        });
    }
    Ok((changes, words.flag("--check")))
}

fn app_settings(words: &mut Words) -> Result<Request, ArgError> {
    let (changes, check_only) = setting_changes(words)?;
    Ok(if changes.is_empty() && !check_only {
        Request::AppSettings
    } else {
        Request::ChangeAppSettings {
            changes,
            check_only,
        }
    })
}

fn settings(words: &mut Words) -> Result<Request, ArgError> {
    let id = words.id()?;
    let (changes, check_only) = setting_changes(words)?;
    if changes.is_empty() && !check_only {
        return Ok(Request::Settings(id));
    }
    Ok(Request::ChangeSettings {
        id,
        changes,
        check_only,
    })
}

fn call(words: &mut Words) -> Result<Request, ArgError> {
    let operation = parsed("operation", &words.next("an operation")?)?;
    let args = words.one("--args")?.unwrap_or_else(|| "{}".to_owned());
    let args = serde_json::from_str(&args)
        .map_err(|error| ArgError::InvalidValue(format!("--args is not valid JSON: {error}")))?;
    let mut inputs = Vec::new();
    for input in words.all("--input") {
        let (slot, path) = input.split_once('=').ok_or_else(|| {
            ArgError::InvalidValue(format!("write --input slot=file, not '{input}'"))
        })?;
        inputs.push(InputFile {
            slot: slot.to_owned(),
            path: absolute(path)?,
            media: None,
        });
    }
    let out = words
        .one("--out")?
        .map(|path| absolute(&path))
        .transpose()?;
    Ok(Request::Call(CallRequest {
        operation,
        args,
        inputs,
        out,
    }))
}
