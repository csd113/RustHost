//! A plugin's `settings.toml` and `secrets.toml`.
//!
//! The files hold only what the operator changed. Everything else follows the
//! defaults of the installed version.

use std::{collections::BTreeMap, fmt::Write as _};

use rusthost_package::{
    manifest::{Lifecycle, LimitKey, PluginManifest},
    plugin::PluginPackage,
    schema::{Apply, Kind, Schema},
};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value as Json};
use toml::{Table, Value};

const LIMITS: &str = "limits";
const SETTINGS: &str = "settings";
/// How interfaces name a limit, next to the plugin's own settings.
const LIMIT_PREFIX: &str = "limits.";
const MISSING: &str = "needs a value";

/// Values by name. Never shown, logged or sent to another plugin.
pub type Secrets = BTreeMap<String, String>;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SettingProblem {
    pub key: String,
    pub message: String,
    /// There is no value yet, rather than a wrong one.
    pub missing: bool,
}

/// One row of a settings page.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SettingView {
    pub key: String,
    pub title: String,
    pub description: String,
    pub unit: Option<String>,
    /// The value in use. A secret says only whether it is set.
    pub value: String,
    pub default: Option<String>,
    /// Set by the operator, not a default.
    pub changed: bool,
    pub secret: bool,
    /// Accepted form, such as `integer, 1 to 100`.
    pub accepts: String,
    /// Takes effect after a restart, not with the next job.
    pub needs_restart: bool,
    pub problem: Option<String>,
}

/// One change requested by an operator.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum SettingChange {
    Set { key: String, value: String },
    Reset { key: String },
    ResetAll,
}

/// The values a plugin works with.
#[derive(Clone, Default)]
pub struct Effective {
    pub limits: BTreeMap<LimitKey, u64>,
    pub settings: Map<String, Json>,
    pub secrets: Secrets,
}

impl Effective {
    pub fn limit(&self, key: LimitKey) -> u64 {
        self.limits.get(&key).copied().unwrap_or(1)
    }

    /// The limits a plugin is told about, because it has to obey them.
    pub fn announced_limits(&self) -> Map<String, Json> {
        [
            LimitKey::WorkerThreads,
            LimitKey::MaxConcurrentJobs,
            LimitKey::MaxConcurrentRequests,
        ]
        .into_iter()
        .map(|key| (key.name().to_owned(), Json::from(self.limit(key))))
        .collect()
    }
}

#[derive(Debug, Clone, Default, PartialEq)]
pub struct SettingsFile {
    limits: BTreeMap<LimitKey, u64>,
    settings: Table,
}

impl SettingsFile {
    /// Read the file. The values are checked by [`Self::problems`].
    ///
    /// # Errors
    /// Names every entry that has no meaning.
    pub fn parse(text: &str) -> Result<Self, String> {
        let table: Table = text
            .parse()
            .map_err(|error: toml::de::Error| error.message().to_owned())?;
        let mut file = Self::default();
        let mut problems = Vec::new();
        for (name, value) in table {
            match (name.as_str(), value) {
                (LIMITS, Value::Table(limits)) => {
                    for (key, value) in limits {
                        match LimitKey::from_name(&key).map(|limit| (limit, limit.read(&value))) {
                            Some((limit, Ok(amount))) => {
                                file.limits.insert(limit, amount);
                            }
                            Some((_, Err(problem))) => {
                                problems.push(format!("[limits] {key} {problem}"));
                            }
                            None => problems.push(format!("[limits] {key} is not a limit")),
                        }
                    }
                }
                (SETTINGS, Value::Table(settings)) => file.settings = settings,
                _ => problems.push(format!(
                    "only [limits] and [settings] may be here, not {name}"
                )),
            }
        }
        if problems.is_empty() {
            Ok(file)
        } else {
            Err(problems.join("; "))
        }
    }

    /// The file's text: the operator's values, and every default as a comment.
    pub fn render(&self, package: &PluginPackage) -> String {
        let manifest = &package.manifest;
        let mut text = format!(
            "# Settings of the {} plugin.\n\
             # RustHost rewrites this file when settings are saved in its interface.\n\
             # A value behind \"#\" is a default; remove the \"#\" to change it.\n\n[limits]\n",
            one_line(&manifest.name)
        );
        for key in LimitKey::ALL {
            let _ = writeln!(text, "# {}", key.description());
            let set = self.limits.get(&key);
            let amount = set.map_or_else(|| manifest.limits.get(key).default, |amount| *amount);
            push_entry(&mut text, key.name(), &key.write(amount), set.is_some());
        }
        text.push_str("\n[settings]\n");
        let mut unused = self.settings.clone();
        for (name, schema) in properties(package) {
            let set = unused.remove(name);
            let _ = writeln!(text, "# {}", describe(name, schema));
            if schema.hints.secret {
                text.push_str("# (a secret: set it in the interface or in secrets.toml)\n");
            }
            let default = schema.default.as_ref().and_then(to_toml);
            if let Some(value) = set.as_ref().or(default.as_ref()) {
                push_entry(&mut text, name, value, set.is_some());
            }
        }
        if !unused.is_empty() {
            text.push_str("\n# Not used by the installed version.\n");
            for (name, value) in &unused {
                push_entry(&mut text, name, value, true);
            }
        }
        text
    }

    /// Why the plugin cannot run with these values, one entry per setting.
    pub fn problems(&self, package: &PluginPackage, secrets: &Secrets) -> Vec<SettingProblem> {
        let mut problems = Vec::new();
        let mut report = |key: String, message: String| {
            problems.push(SettingProblem {
                key,
                missing: message == MISSING,
                message,
            });
        };
        for (key, amount) in &self.limits {
            if let Err(message) = package.manifest.limits.get(*key).check(*key, *amount) {
                report(format!("{LIMIT_PREFIX}{}", key.name()), message);
            }
        }
        let required = settings_schema(package).map_or(&[][..], |schema| &schema.required);
        for (name, schema) in properties(package) {
            let set = self.settings.get(name);
            if schema.hints.secret {
                if set.is_some() {
                    report(
                        name.to_owned(),
                        "is a secret and belongs in secrets.toml".to_owned(),
                    );
                } else if required.contains(name) && !secrets.contains_key(name) {
                    report(name.to_owned(), MISSING.to_owned());
                }
            } else if let Some(value) = set {
                if let Err(messages) = schema.check(&to_json(value)) {
                    report(name.to_owned(), messages.join("; "));
                }
            } else if required.contains(name) && schema.default.is_none() {
                report(name.to_owned(), MISSING.to_owned());
            }
        }
        problems
    }

    /// Names of saved values that this version does not know.
    pub fn unused(&self, package: &PluginPackage) -> Vec<String> {
        let is_known = |name: &str| properties(package).any(|(known, _)| known == name);
        let names = self.settings.keys().filter(|name| !is_known(name));
        names.cloned().collect()
    }

    pub fn effective(&self, package: &PluginPackage, secrets: &Secrets) -> Effective {
        Effective {
            limits: LimitKey::ALL
                .into_iter()
                .map(|key| (key, self.limit(&package.manifest, key)))
                .collect(),
            settings: properties(package)
                .filter(|(_, schema)| !schema.hints.secret)
                .filter_map(|(name, schema)| {
                    let value = self.settings.get(name).map(to_json);
                    Some((name.clone(), value.or_else(|| schema.default.clone())?))
                })
                .collect(),
            secrets: secrets
                .iter()
                .filter(|(name, _)| is_secret(package, name))
                .map(|(name, value)| (name.clone(), value.clone()))
                .collect(),
        }
    }

    fn limit(&self, manifest: &PluginManifest, key: LimitKey) -> u64 {
        self.limits
            .get(&key)
            .copied()
            .unwrap_or_else(|| manifest.limits.get(key).default)
    }

    /// Apply one change to this copy. Nothing is saved.
    ///
    /// # Errors
    /// Explains an unknown key or a value of the wrong form.
    pub fn apply(&mut self, package: &PluginPackage, change: &SettingChange) -> Result<(), String> {
        let (key, value) = match change {
            SettingChange::ResetAll => {
                *self = Self::default();
                return Ok(());
            }
            SettingChange::Set { key, value } => (key, Some(value)),
            SettingChange::Reset { key } => (key, None),
        };
        if let Some(name) = key.strip_prefix(LIMIT_PREFIX) {
            let limit =
                LimitKey::from_name(name).ok_or_else(|| format!("'{name}' is not a limit"))?;
            match value {
                Some(value) => {
                    let amount = limit
                        .read_text(value)
                        .map_err(|error| format!("{key} {error}"))?;
                    self.limits.insert(limit, amount);
                }
                None => drop(self.limits.remove(&limit)),
            }
            return Ok(());
        }
        let Some(value) = value else {
            self.settings.remove(key);
            return Ok(());
        };
        let schema = settings_schema(package)
            .and_then(|schema| schema.properties.get(key))
            .ok_or_else(|| format!("'{key}' is not a setting of this plugin"))?;
        if schema.hints.secret {
            return Err(format!("{key} is a secret; set it as one"));
        }
        let value = read_text(schema.kind, value).map_err(|error| format!("{key} {error}"))?;
        self.settings.insert(key.clone(), value);
        Ok(())
    }

    pub fn views(&self, package: &PluginPackage, secrets: &Secrets) -> Vec<SettingView> {
        let mut problems: BTreeMap<String, String> = self
            .problems(package, secrets)
            .into_iter()
            .map(|problem| (problem.key, problem.message))
            .collect();
        let manifest = &package.manifest;
        let limits = LimitKey::ALL.into_iter().map(|limit| {
            let bounds = manifest.limits.get(limit);
            let key = format!("{LIMIT_PREFIX}{}", limit.name());
            SettingView {
                title: limit.name().replace('_', " "),
                description: limit.description().to_owned(),
                unit: None,
                value: limit.display(self.limit(manifest, limit)),
                default: Some(limit.display(bounds.default)),
                changed: self.limits.contains_key(&limit),
                secret: false,
                accepts: range(
                    "",
                    bounds.min.map(|min| limit.display(min)),
                    bounds.max.map(|max| limit.display(max)),
                ),
                needs_restart: read_at_start(manifest, limit),
                problem: problems.remove(&key),
                key,
            }
        });
        let mut views: Vec<_> = limits.collect();
        for (name, schema) in properties(package) {
            views.push(self.setting_view(name, schema, secrets, problems.remove(name)));
        }
        views
    }

    fn setting_view(
        &self,
        name: &str,
        schema: &Schema,
        secrets: &Secrets,
        problem: Option<String>,
    ) -> SettingView {
        let secret = schema.hints.secret;
        let set = self.settings.get(name);
        let changed = if secret {
            secrets.contains_key(name)
        } else {
            set.is_some()
        };
        let default = schema.default.as_ref().map(show);
        let value = if secret {
            if changed { "(set)" } else { "(not set)" }.to_owned()
        } else {
            set.map(|value| show(&to_json(value)))
                .or_else(|| default.clone())
                .unwrap_or_default()
        };
        let accepts = if schema.choices.is_empty() {
            range(
                schema.kind.label(),
                schema.minimum.as_ref().map(ToString::to_string),
                schema.maximum.as_ref().map(ToString::to_string),
            )
        } else {
            let choices: Vec<String> = schema.choices.iter().map(show).collect();
            choices.join(", ")
        };
        SettingView {
            key: name.to_owned(),
            title: schema.title.clone().unwrap_or_else(|| name.to_owned()),
            description: schema.description.clone().unwrap_or_default(),
            unit: schema.hints.unit.clone(),
            value,
            default,
            changed,
            secret,
            accepts,
            needs_restart: schema.hints.apply == Apply::Restart,
            problem,
        }
    }

    /// Whether going from `old` to `self` changes a value that a running
    /// plugin reads only when it starts.
    pub fn needs_restart(&self, old: &Self, package: &PluginPackage) -> bool {
        let manifest = &package.manifest;
        let limits = LimitKey::ALL.into_iter().any(|key| {
            read_at_start(manifest, key) && self.limit(manifest, key) != old.limit(manifest, key)
        });
        limits
            || properties(package).any(|(name, schema)| {
                schema.hints.apply == Apply::Restart
                    && self.settings.get(name) != old.settings.get(name)
            })
    }
}

/// Whether a running plugin may use the old value of a limit until it restarts.
/// The host enforces the others itself. A service sets up its threads once.
fn read_at_start(manifest: &PluginManifest, key: LimitKey) -> bool {
    key == LimitKey::WorkerThreads && manifest.process.lifecycle == Lifecycle::Persistent
}

fn settings_schema(package: &PluginPackage) -> Option<&Schema> {
    package.schema(package.manifest.settings.as_deref()?)
}

fn properties(package: &PluginPackage) -> impl Iterator<Item = (&String, &Schema)> {
    settings_schema(package)
        .into_iter()
        .flat_map(|schema| &schema.properties)
}

pub fn is_secret(package: &PluginPackage, name: &str) -> bool {
    settings_schema(package)
        .and_then(|schema| schema.properties.get(name))
        .is_some_and(|schema| schema.hints.secret)
}

/// Read `secrets.toml`.
///
/// # Errors
/// Says what is wrong without repeating any value.
pub fn parse_secrets(text: &str) -> Result<Secrets, String> {
    toml::from_str(text)
        .map_err(|_private| "must contain only lines like name = \"value\"".to_owned())
}

pub fn render_secrets(secrets: &Secrets) -> String {
    let mut text = "# Secrets of this plugin. Keep this file private.\n".to_owned();
    for (name, value) in secrets {
        push_entry(&mut text, name, &Value::String(value.clone()), true);
    }
    text
}

fn push_entry(text: &mut String, name: &str, value: &Value, set: bool) {
    let entry = Table::from_iter([(name.to_owned(), value.clone())]).to_string();
    // A multi-line value would leave the comment, so only its presence is noted.
    if set {
        text.push_str(entry.trim_end());
        text.push('\n');
    } else if entry.trim_end().contains('\n') {
        let _ = writeln!(text, "# {name} has a longer default");
    } else {
        let _ = writeln!(text, "# {}", entry.trim_end());
    }
}

fn describe(name: &str, schema: &Schema) -> String {
    let title = schema.title.as_deref().unwrap_or(name);
    let mut text = one_line(title);
    if let Some(unit) = &schema.hints.unit {
        let _ = write!(text, " ({})", one_line(unit));
    }
    if let Some(description) = &schema.description {
        let _ = write!(text, ": {}", one_line(description));
    }
    text
}

fn one_line(text: &str) -> String {
    text.replace(char::is_control, " ")
}

fn range(kind: &str, min: Option<String>, max: Option<String>) -> String {
    let bounds = match (min, max) {
        (Some(min), Some(max)) => format!("{min} to {max}"),
        (Some(min), None) => format!("{min} or more"),
        (None, Some(max)) => format!("up to {max}"),
        (None, None) => String::new(),
    };
    match (kind.is_empty(), bounds.is_empty()) {
        (true, _) => bounds,
        (_, true) => kind.to_owned(),
        _ => format!("{kind}, {bounds}"),
    }
}

fn show(value: &Json) -> String {
    value
        .as_str()
        .map_or_else(|| value.to_string(), str::to_owned)
}

/// A setting is always a scalar; anything else becomes a value no schema
/// accepts.
fn to_json(value: &Value) -> Json {
    match value {
        Value::String(text) => Json::from(text.as_str()),
        Value::Integer(number) => Json::from(*number),
        Value::Float(number) => Json::from(*number),
        Value::Boolean(flag) => Json::from(*flag),
        Value::Datetime(_) | Value::Array(_) | Value::Table(_) => Json::Null,
    }
}

fn to_toml(value: &Json) -> Option<Value> {
    match value {
        Json::String(text) => Some(Value::String(text.clone())),
        Json::Bool(flag) => Some(Value::Boolean(*flag)),
        Json::Number(number) => number
            .as_i64()
            .map(Value::Integer)
            .or_else(|| number.as_f64().map(Value::Float)),
        Json::Null | Json::Array(_) | Json::Object(_) => None,
    }
}

/// Read a value typed by an operator.
fn read_text(kind: Kind, text: &str) -> Result<Value, &'static str> {
    match kind {
        Kind::Integer => text
            .parse()
            .map(Value::Integer)
            .map_err(|_not_a_number| "must be a whole number"),
        Kind::Number => text
            .parse()
            .map(Value::Float)
            .map_err(|_not_a_number| "must be a number"),
        Kind::Boolean => text
            .parse()
            .map(Value::Boolean)
            .map_err(|_not_a_flag| "must be true or false"),
        Kind::String | Kind::Object | Kind::Array => Ok(Value::String(text.to_owned())),
    }
}
