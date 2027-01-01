//! The `settings.toml` and `secrets.toml` of a plugin or an application.
//!
//! The files hold only what the operator changed. Everything else follows the
//! defaults of the installed version.

use std::{collections::BTreeMap, fmt::Write as _};

use rusthost_package::{
    manifest::{Lifecycle, Limit, LimitKey, Unit},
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
// Keep the stored name intact. Escape only interface keys that would be
// interpreted as a host limit or as an escape themselves.
fn setting_key(name: &str) -> String {
    if name.starts_with(LIMIT_PREFIX) || name.starts_with("settings.") {
        format!("settings.{name}")
    } else {
        name.to_owned()
    }
}

fn setting_name(key: &str) -> &str {
    key.strip_prefix("settings.")
        .filter(|name| name.starts_with(LIMIT_PREFIX) || name.starts_with("settings."))
        .unwrap_or(key)
}

const MISSING: &str = "needs a value";
pub const MAX_FILE_BYTES: u64 = 1024 * 1024;
pub const SETTINGS_FILE: &str = "settings.toml";
pub const SECRETS_FILE: &str = "secrets.toml";

/// The complete file, checked before a preview succeeds or an owner is claimed.
pub struct SettingsText {
    pub name: &'static str,
    pub text: String,
}

impl SettingsText {
    fn new(name: &'static str, text: String) -> Result<Self, String> {
        if u64::try_from(text.len()).unwrap_or(u64::MAX) > MAX_FILE_BYTES {
            return Err(format!("{name} would be too large"));
        }
        Ok(Self { name, text })
    }
}

/// The limits that one kind of package has.
pub trait LimitName: Copy + Ord + 'static {
    const ALL: &'static [Self];

    fn name(self) -> &'static str;
    fn description(self) -> &'static str;
    fn unit(self) -> Unit;

    fn from_name(name: &str) -> Option<Self> {
        Self::ALL.iter().copied().find(|key| key.name() == name)
    }
}

impl LimitName for LimitKey {
    const ALL: &'static [Self] = &Self::ALL;

    fn name(self) -> &'static str {
        self.name()
    }

    fn description(self) -> &'static str {
        self.description()
    }

    fn unit(self) -> Unit {
        self.unit()
    }
}

/// What an operator can set.
pub trait Configurable {
    type Limit: LimitName;
    /// "plugin" or "application".
    const KIND: &'static str;

    fn title(&self) -> &str;
    fn bounds(&self, limit: Self::Limit) -> Limit;
    fn schema(&self) -> Option<&Schema>;
    /// Whether it keeps the old value of a limit until it restarts. The host
    /// enforces the others itself.
    fn read_at_start(&self, limit: Self::Limit) -> bool;

    /// Applications reload their settings when saved.
    fn setting_at_start(&self, _schema: &Schema) -> bool {
        false
    }
}

impl Configurable for PluginPackage {
    type Limit = LimitKey;
    const KIND: &'static str = "plugin";

    fn title(&self) -> &str {
        &self.manifest.name
    }

    fn bounds(&self, limit: LimitKey) -> Limit {
        self.manifest.limits.get(limit)
    }

    fn schema(&self) -> Option<&Schema> {
        self.schema(self.manifest.settings.as_deref()?)
    }

    /// A service sets up its threads once.
    fn read_at_start(&self, limit: LimitKey) -> bool {
        limit == LimitKey::WorkerThreads && self.manifest.process.lifecycle == Lifecycle::Persistent
    }

    fn setting_at_start(&self, schema: &Schema) -> bool {
        // Secrets travel only in the initial hello. On-demand processes
        // are replaced automatically when any setting changes.
        self.manifest.process.lifecycle == Lifecycle::Persistent
            && (schema.hints.secret || schema.hints.apply == Apply::Restart)
    }
}

/// Values by name. Never shown, logged or sent to another plugin.
pub type Secrets = BTreeMap<String, String>;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SettingProblem {
    pub key: String,
    pub message: String,
    /// There is no value yet, rather than a wrong one.
    pub missing: bool,
}

/// Which control fits a setting. `accepts` says it in words.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Input {
    Text,
    Number,
    Switch,
    Choice(Vec<String>),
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
    pub input: Input,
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

/// The values a package works with.
#[derive(Clone, PartialEq, Eq)]
pub struct Effective<L: LimitName = LimitKey> {
    limits: BTreeMap<L, u64>,
    pub settings: Map<String, Json>,
    pub secrets: Secrets,
}

impl<L: LimitName> Effective<L> {
    pub fn limit(&self, key: L) -> u64 {
        self.limits.get(&key).copied().unwrap_or(1)
    }
}

impl Effective {
    /// Compare all saved values with those read at startup. A later live
    /// edit must not hide an earlier change that still needs a restart.
    pub fn needs_restart(&self, package: &PluginPackage, started: &Self) -> bool {
        self.secrets != started.secrets
            || LimitKey::ALL
                .into_iter()
                .any(|key| package.read_at_start(key) && self.limit(key) != started.limit(key))
            || properties(package).any(|(name, schema)| {
                package.setting_at_start(schema)
                    && self.settings.get(name) != started.settings.get(name)
            })
    }

    /// A persistent process receives complete tables. Leave restart-only
    /// fields at their original values, including absent optional fields.
    pub fn service_settings(
        &self,
        package: &PluginPackage,
        started: &Self,
    ) -> rusthost_plugin::protocol::Settings {
        let settings = properties(package)
            .filter(|(_, schema)| !schema.hints.secret)
            .filter_map(|(key, schema)| {
                let values = if package.setting_at_start(schema) {
                    started
                } else {
                    self
                };
                Some((key.clone(), values.settings.get(key)?.clone()))
            })
            .collect();
        let mut limits = self.announced_limits();
        for key in LimitKey::ALL {
            if package.read_at_start(key)
                && let Some(value) = limits.get_mut(key.name())
            {
                *value = Json::from(started.limit(key));
            }
        }
        rusthost_plugin::protocol::Settings { settings, limits }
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

#[derive(Debug, Clone, PartialEq)]
pub struct SettingsFile<L: LimitName = LimitKey> {
    limits: BTreeMap<L, u64>,
    settings: Table,
}

impl<L: LimitName> Default for SettingsFile<L> {
    fn default() -> Self {
        Self {
            limits: BTreeMap::new(),
            settings: Table::new(),
        }
    }
}

impl<L: LimitName> SettingsFile<L> {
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
                        match L::from_name(&key).map(|limit| (limit, limit.unit().read(&value))) {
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
    pub fn render(&self, package: &impl Configurable<Limit = L>) -> Result<SettingsText, String> {
        let mut text = format!(
            "# Settings of the {} {}.\n\
             # RustHost rewrites this file when settings are saved in its interface.\n\
             # A value behind \"#\" is a default; remove the \"#\" to change it.\n\n[limits]\n",
            one_line(package.title()),
            kind(package)
        );
        for key in L::ALL.iter().copied() {
            let _ = writeln!(text, "# {}", key.description());
            let set = self.limits.get(&key);
            let amount = set.map_or_else(|| package.bounds(key).default, |amount| *amount);
            push_entry(
                &mut text,
                key.name(),
                &key.unit().write(amount),
                set.is_some(),
            );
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
        SettingsText::new(SETTINGS_FILE, text)
    }

    /// Why the plugin cannot run with these values, one entry per setting.
    pub fn problems(
        &self,
        package: &impl Configurable<Limit = L>,
        secrets: &Secrets,
    ) -> Vec<SettingProblem> {
        let mut problems = Vec::new();
        let mut report = |key: String, message: String| {
            problems.push(SettingProblem {
                key,
                missing: message == MISSING,
                message,
            });
        };
        for (key, amount) in &self.limits {
            if let Err(message) = package.bounds(*key).check(key.unit(), *amount) {
                report(format!("{LIMIT_PREFIX}{}", key.name()), message);
            }
        }
        let required = package.schema().map_or(&[][..], |schema| &schema.required);
        for (name, schema) in properties(package) {
            let set = self.settings.get(name);
            if schema.hints.secret {
                if set.is_some() {
                    report(
                        setting_key(name),
                        "is a secret and belongs in secrets.toml".to_owned(),
                    );
                } else if let Some(secret) = secrets.get(name) {
                    if let Err(message) = check_secret(schema, secret) {
                        report(setting_key(name), message.to_owned());
                    }
                } else if required.contains(name) {
                    report(setting_key(name), MISSING.to_owned());
                }
            } else if let Some(value) = set {
                if let Err(messages) = schema.check(&to_json(value)) {
                    // The report names the setting in place of "the value".
                    let messages: Vec<_> = messages
                        .iter()
                        .map(|message| message.strip_prefix("the value ").unwrap_or(message))
                        .collect();
                    report(setting_key(name), messages.join("; "));
                }
            } else if required.contains(name) && schema.default.is_none() {
                report(setting_key(name), MISSING.to_owned());
            }
        }
        if problems.is_empty()
            && let Some(schema) = package.schema().filter(|schema| !schema.choices.is_empty())
        {
            let values = self.effective(package, secrets);
            let mut fields = values.settings;
            fields.extend(
                values
                    .secrets
                    .into_iter()
                    .map(|(key, text)| (key, Json::String(text))),
            );
            if schema.check(&Json::Object(fields)).is_err() {
                problems.push(SettingProblem {
                    key: SETTINGS.to_owned(),
                    missing: false,
                    message: "the combination of settings is not allowed".to_owned(),
                });
            }
        }
        problems
    }

    /// Names of saved values that this version does not know.
    pub fn unused(&self, package: &impl Configurable<Limit = L>) -> Vec<String> {
        let is_known = |name: &str| properties(package).any(|(known, _)| known == name);
        let names = self.settings.keys().filter(|name| !is_known(name));
        names.cloned().collect()
    }

    pub fn effective(
        &self,
        package: &impl Configurable<Limit = L>,
        secrets: &Secrets,
    ) -> Effective<L> {
        Effective {
            limits: L::ALL
                .iter()
                .map(|key| (*key, self.limit(package, *key)))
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
                .filter(|(name, _)| secret_schema(package, name).is_some())
                .map(|(name, value)| (name.clone(), value.clone()))
                .collect(),
        }
    }

    fn limit(&self, package: &impl Configurable<Limit = L>, key: L) -> u64 {
        self.limits
            .get(&key)
            .copied()
            .unwrap_or_else(|| package.bounds(key).default)
    }

    /// Apply all changes to a draft. A missing value can still be set with
    /// the next change. Existing values must be valid before we save them.
    pub fn edit(
        &mut self,
        package: &impl Configurable<Limit = L>,
        changes: &[SettingChange],
        secrets: &Secrets,
    ) -> Result<SettingsText, String> {
        for change in changes {
            self.apply(package, change)?;
        }
        let problems: Vec<_> = self
            .problems(package, secrets)
            .into_iter()
            .filter(|problem| !problem.missing)
            .map(|problem| format!("{} {}", problem.key, problem.message))
            .collect();
        if !problems.is_empty() {
            return Err(problems.join("; "));
        }
        self.render(package)
    }

    fn reset(&mut self, change: &SettingChange) -> Result<(), String> {
        match change {
            SettingChange::ResetAll => *self = Self::default(),
            SettingChange::Reset { key } => {
                if let Some(name) = key.strip_prefix(LIMIT_PREFIX) {
                    let limit =
                        L::from_name(name).ok_or_else(|| format!("'{name}' is not a limit"))?;
                    self.limits.remove(&limit);
                } else {
                    self.settings.remove(setting_name(key));
                }
            }
            SettingChange::Set { key: _, value: _ } => {
                return Err("Only resets are possible without a working package".to_owned());
            }
        }
        Ok(())
    }

    /// An unreadable package cannot supply defaults or authorize new values.
    /// Preserve all other overrides. The installation review checks the result
    /// against the staged schema, even for an offline CLI repair.
    pub(crate) fn repair(mut self, changes: &[SettingChange]) -> Result<SettingsText, String> {
        for change in changes {
            self.reset(change)?;
        }
        let mut text = "[limits]\n".to_owned();
        for (key, amount) in self.limits {
            push_entry(&mut text, key.name(), &key.unit().write(amount), true);
        }
        text.push_str("\n[settings]\n");
        for (key, value) in &self.settings {
            push_entry(&mut text, key, value, true);
        }
        SettingsText::new(SETTINGS_FILE, text)
    }

    /// Apply one change to this copy. Nothing is saved.
    ///
    /// # Errors
    /// Explains an unknown key or a value of the wrong form.
    fn apply(
        &mut self,
        package: &impl Configurable<Limit = L>,
        change: &SettingChange,
    ) -> Result<(), String> {
        let SettingChange::Set { key, value } = change else {
            return self.reset(change);
        };
        if let Some(name) = key.strip_prefix(LIMIT_PREFIX) {
            let limit = L::from_name(name).ok_or_else(|| format!("'{name}' is not a limit"))?;
            let amount = limit
                .unit()
                .read_text(value)
                .map_err(|error| format!("{key} {error}"))?;
            self.limits.insert(limit, amount);
            return Ok(());
        }
        let key = setting_name(key);
        let schema = package
            .schema()
            .and_then(|schema| schema.properties.get(key))
            .ok_or_else(|| format!("'{key}' is not a setting of this {}", kind(package)))?;
        if schema.hints.secret {
            return Err(format!("{key} is a secret; set it as one"));
        }
        let value = read_text(schema.kind, value).map_err(|error| format!("{key} {error}"))?;
        self.settings.insert(key.to_owned(), value);
        Ok(())
    }

    pub fn views(
        &self,
        package: &impl Configurable<Limit = L>,
        secrets: &Secrets,
    ) -> Vec<SettingView> {
        let mut problems: BTreeMap<String, String> = self
            .problems(package, secrets)
            .into_iter()
            .map(|problem| (problem.key, problem.message))
            .collect();
        let limits = L::ALL.iter().copied().map(|limit| {
            let (bounds, unit) = (package.bounds(limit), limit.unit());
            let key = format!("{LIMIT_PREFIX}{}", limit.name());
            SettingView {
                title: limit.name().replace('_', " "),
                description: limit.description().to_owned(),
                unit: None,
                value: unit.display(self.limit(package, limit)),
                default: Some(unit.display(bounds.default)),
                changed: self.limits.contains_key(&limit),
                secret: false,
                input: match unit {
                    Unit::Count => Input::Number,
                    Unit::Milliseconds | Unit::Bytes => Input::Text,
                },
                accepts: range(
                    "",
                    bounds.min.map(|min| unit.display(min)),
                    bounds.max.map(|max| unit.display(max)),
                ),
                needs_restart: package.read_at_start(limit),
                problem: problems.remove(&key),
                key,
            }
        });
        let mut views: Vec<_> = limits.collect();
        for (name, schema) in properties(package) {
            views.push(self.setting_view(
                name,
                schema,
                secrets,
                problems.remove(&setting_key(name)),
                package.setting_at_start(schema),
            ));
        }
        views
    }

    fn setting_view(
        &self,
        name: &str,
        schema: &Schema,
        secrets: &Secrets,
        problem: Option<String>,
        needs_restart: bool,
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
        let (accepts, input) = if schema.choices.is_empty() {
            let accepts = range(
                schema.kind.label(),
                schema.minimum.as_ref().map(ToString::to_string),
                schema.maximum.as_ref().map(ToString::to_string),
            );
            let input = match schema.kind {
                Kind::Integer | Kind::Number => Input::Number,
                Kind::Boolean => Input::Switch,
                Kind::String | Kind::Array | Kind::Object => Input::Text,
            };
            (accepts, input)
        } else {
            let choices: Vec<String> = schema.choices.iter().map(show).collect();
            (choices.join(", "), Input::Choice(choices))
        };
        SettingView {
            key: setting_key(name),
            title: schema.title.clone().unwrap_or_else(|| name.to_owned()),
            description: schema.description.clone().unwrap_or_default(),
            unit: schema.hints.unit.clone(),
            value,
            default,
            changed,
            secret,
            input,
            accepts,
            needs_restart,
            problem,
        }
    }
}

const fn kind<P: Configurable>(_package: &P) -> &'static str {
    P::KIND
}

fn properties(package: &impl Configurable) -> impl Iterator<Item = (&String, &Schema)> {
    package
        .schema()
        .into_iter()
        .flat_map(|schema| &schema.properties)
}

fn secret_schema<'a>(package: &'a impl Configurable, name: &str) -> Option<&'a Schema> {
    package
        .schema()
        .and_then(|schema| schema.properties.get(name))
        .filter(|schema| schema.hints.secret)
}

fn check_secret(schema: &Schema, value: &str) -> Result<(), &'static str> {
    if value.is_empty() {
        return Err("cannot be empty");
    }
    schema
        .check(&Json::String(value.to_owned()))
        .map_err(|_private| "does not meet the requirements for this secret")
}

/// Read `secrets.toml`.
///
/// # Errors
/// Says what is wrong without repeating any value.
pub fn parse_secrets(text: &str) -> Result<Secrets, String> {
    toml::from_str(text)
        .map_err(|_private| "must contain only lines like name = \"value\"".to_owned())
}

/// Change one secret on a private copy. Other saved secrets may belong to
/// a different version, or still need correcting.
pub fn edit_secret<L: LimitName>(
    package: &impl Configurable<Limit = L>,
    settings: &SettingsFile<L>,
    secrets: &mut Secrets,
    name: &str,
    value: Option<String>,
) -> Result<SettingsText, String> {
    let name = setting_name(name);
    let schema = secret_schema(package, name)
        .ok_or_else(|| format!("'{name}' is not a secret of this {}", kind(package)))?;
    if let Some(value) = value {
        check_secret(schema, &value).map_err(|problem| format!("{name} {problem}"))?;
        secrets.insert(name.to_owned(), value);
    } else {
        secrets.remove(name);
    }
    // Other missing values may still be supplied in a later edit. When
    // complete, apply the same object constraint as for ordinary settings.
    if package
        .schema()
        .is_some_and(|schema| !schema.choices.is_empty())
        && let Some(problem) = settings
            .problems(package, secrets)
            .into_iter()
            .find(|problem| !problem.missing)
    {
        return Err(format!("{} {}", problem.key, problem.message));
    }
    render_secrets(secrets)
}

pub fn clear_saved_secret(mut secrets: Secrets, name: &str) -> Result<SettingsText, String> {
    if secrets.remove(setting_name(name)).is_none() {
        return Err("No such saved secret".to_owned());
    }
    render_secrets(&secrets)
}

fn render_secrets(secrets: &Secrets) -> Result<SettingsText, String> {
    let mut text = "# Secrets. Keep this file private.\n".to_owned();
    for (name, value) in secrets {
        push_entry(&mut text, name, &Value::String(value.clone()), true);
    }
    SettingsText::new(SECRETS_FILE, text)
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
        Kind::Number => text.parse().map(Value::Integer).or_else(|_not_integer| {
            text.parse()
                .map(Value::Float)
                .map_err(|_not_a_number| "must be a number")
        }),
        Kind::Boolean => text
            .parse()
            .map(Value::Boolean)
            .map_err(|_not_a_flag| "must be true or false"),
        Kind::String | Kind::Object | Kind::Array => Ok(Value::String(text.to_owned())),
    }
}
