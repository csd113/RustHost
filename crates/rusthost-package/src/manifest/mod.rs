//! `plugin.toml`.

pub mod app;
mod fields;
mod limits;
pub mod routes;

use std::{collections::BTreeSet, fmt, str::FromStr};

use semver::{Version, VersionReq};
use serde::{Deserialize, Serialize};
use toml::{Table, Value};

pub use limits::{Limit, LimitKey, Limits, Unit};

use crate::{
    FORMAT,
    id::{OperationId, PackageId},
    problem::Problems,
    signature::PublisherKey,
};
use fields::Fields;

/// Name of the manifest inside a plugin package.
pub const PLUGIN_MANIFEST: &str = "plugin.toml";

macro_rules! named_values {
    ($(#[$meta:meta])* $name:ident { $($(#[$inner:meta])* $variant:ident = $text:literal),+ $(,)? }) => {
        $(#[$meta])*
        #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
        #[serde(rename_all = "kebab-case")]
        pub enum $name { $($(#[$inner])* $variant),+ }

        impl $name {
            #[must_use]
            pub const fn label(self) -> &'static str {
                match self { $(Self::$variant => $text),+ }
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(self.label())
            }
        }

        impl FromStr for $name {
            type Err = String;

            fn from_str(text: &str) -> Result<Self, Self::Err> {
                match text {
                    $($text => Ok(Self::$variant),)+
                    _ => Err(format!("must be one of {}", [$($text),+].join(", "))),
                }
            }
        }
    };
}
use named_values;

named_values! {
    /// When a plugin has a running process.
    Lifecycle {
        /// Started for a call, and stopped after a short idle time.
        OnDemand = "on-demand",
        /// Runs while the plugin is enabled.
        Persistent = "persistent",
    }
}

named_values! {
    /// How an operation runs.
    OperationKind {
        /// Small and quick, without files.
        Request = "request",
        /// Through the job queue, with files and progress.
        Job = "job",
        /// The continuous work of a persistent plugin. It cannot be called.
        Service = "service",
    }
}

named_values! {
    /// Who may call an operation.
    CallerKind {
        App = "app",
        Plugin = "plugin",
        Operator = "operator",
    }
}

named_values! {
    /// A service the host offers to plugins.
    HostCapability {
        /// Forward visitors to the public site over a private stream.
        SiteIngress = "site-ingress",
        SecureRandom = "secure-random",
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Process {
    /// Path inside the package, below `bin/`.
    pub executable: String,
    pub helpers: Vec<String>,
    pub lifecycle: Lifecycle,
}

pub const COMPONENT_TARGET: &str = "wasm32-wasip2";
pub const MAX_COMPONENT_FILES: u32 = 64;
pub const COMPONENT_INTERFACE: &str = "rusthost:plugin@1.0.0";

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EntryPoint {
    Native(Process),
    Component { module: String },
}

impl EntryPoint {
    #[must_use]
    pub const fn is_component(&self) -> bool {
        matches!(self, Self::Component { module: _ })
    }

    #[must_use]
    pub const fn lifecycle(&self) -> Lifecycle {
        match self {
            Self::Native(process) => process.lifecycle,
            Self::Component { module: _ } => Lifecycle::OnDemand,
        }
    }

    #[must_use]
    pub fn path(&self) -> &str {
        match self {
            Self::Native(process) => &process.executable,
            Self::Component { module } => module,
        }
    }
}

/// Files an operation reads or writes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Slot {
    pub name: String,
    pub media: Vec<String>,
    pub min: u32,
    pub max: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Operation {
    pub id: OperationId,
    pub summary: String,
    /// The sentence an operator approves.
    pub permission: String,
    pub since: Version,
    pub kind: OperationKind,
    pub callers: BTreeSet<CallerKind>,
    /// Schema files inside the package.
    pub params: Option<String>,
    pub result: Option<String>,
    pub status: Option<String>,
    pub inputs: Vec<Slot>,
    pub outputs: Vec<Slot>,
}

/// A host service the plugin asks for.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostRequest {
    pub capability: HostCapability,
    pub required: bool,
    pub reason: String,
}

/// Operations of another plugin that this one calls.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PluginDependency {
    pub id: PackageId,
    pub version: VersionReq,
    pub operations: Vec<OperationId>,
    pub required: bool,
    pub reason: String,
    /// Full minisign public key. Without it, the declaring plugin's publisher.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "publisher"
    )]
    pub publisher: Option<PublisherKey>,
}

// Only an omitted publisher selects the default. Explicit null or malformed
// text in a catalogue must never silently acquire the parent's identity.
fn publisher<'de, D: serde::Deserializer<'de>>(input: D) -> Result<Option<PublisherKey>, D::Error> {
    PublisherKey::deserialize(input).map(Some)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PluginManifest {
    pub id: PackageId,
    pub name: String,
    pub version: Version,
    pub description: String,
    pub license: String,
    pub homepage: Option<String>,
    pub issues: Option<String>,
    /// Settings schema file inside the package.
    pub settings: Option<String>,
    pub protocol: Vec<u32>,
    /// Rust target triple. Empty only in a source manifest.
    pub target: String,
    pub entry: EntryPoint,
    pub limits: Limits,
    pub operations: Vec<Operation>,
    pub host: Vec<HostRequest>,
    pub plugins: Vec<PluginDependency>,
}

impl PluginManifest {
    /// Read the manifest of a finished package.
    ///
    /// # Errors
    /// Lists every problem found.
    pub fn parse(text: &str) -> Result<Self, Problems> {
        Self::read(text, true)
    }

    /// Read a manifest from a plugin's source tree. The target may be missing:
    /// `rusthost-pack` fills it in for each platform.
    ///
    /// # Errors
    /// Lists every problem found.
    pub fn parse_source(text: &str) -> Result<Self, Problems> {
        Self::read(text, false)
    }

    #[must_use]
    pub fn operation(&self, id: &str) -> Option<&Operation> {
        self.operations
            .iter()
            .find(|operation| operation.id.as_str() == id)
    }

    /// Schema files with the use of each: settings, or anything else.
    #[must_use]
    pub fn schema_files(&self) -> Vec<(&str, bool)> {
        let operations = self.operations.iter().flat_map(|operation| {
            [&operation.params, &operation.result, &operation.status]
                .into_iter()
                .flatten()
                .map(|file| (file.as_str(), false))
        });
        self.settings
            .iter()
            .map(|file| (file.as_str(), true))
            .chain(operations)
            .collect()
    }

    fn read(text: &str, packaged: bool) -> Result<Self, Problems> {
        let table: Table = text.parse().map_err(|error: toml::de::Error| {
            Problems::one("manifest-syntax", PLUGIN_MANIFEST, error.to_string())
        })?;
        let mut problems = Problems::new();
        let mut top = Fields::new(&table, String::new());
        read_format(&mut top, &mut problems)?;
        let id: Option<PackageId> = top.required_parsed("id", "an ID", &mut problems);
        let version = top.required_parsed("version", "a version such as \"1.2.0\"", &mut problems);
        let name = top.required_text("name", &mut problems);
        let description = top.required_text("description", &mut problems);
        let license = top.required_text("license", &mut problems);
        let homepage = web_address(&mut top, "homepage", &mut problems);
        let issues = web_address(&mut top, "issues", &mut problems);
        let settings = package_path(&mut top, "settings", "schemas/", &mut problems);
        let (protocol, target) = read_compatibility(&mut top, packaged, &mut problems);
        let entry = read_entry(&mut top, &target, &mut problems);
        let limits = top
            .table("limits", &mut problems)
            .map_or_else(Limits::default, |fields| {
                Limits::read(fields, &mut problems)
            });
        let operations = read_operations(&mut top, id.as_ref(), entry.lifecycle(), &mut problems);
        let host = read_host(&mut top, &mut problems);
        let plugins = read_plugins(&mut top, id.as_ref(), &mut problems);
        top.finish(&mut problems);
        let component = entry.is_component();
        if component && (!plugins.is_empty() || settings.is_some()) {
            problems.push(
                "manifest-not-allowed",
                "component",
                "components cannot request settings, secrets or nested plugin calls",
            );
        }
        if component {
            for operation in &operations {
                for slots in [&operation.inputs, &operation.outputs] {
                    let minimum: u64 = slots.iter().map(|s| u64::from(s.min)).sum();
                    if minimum > u64::from(MAX_COMPONENT_FILES)
                        || slots.iter().any(|s| {
                            s.max > MAX_COMPONENT_FILES
                                || s.name.len() > 128
                                || s.media.iter().any(|m| m.len() > 255)
                        })
                    {
                        problems.push(
                            "manifest-value",
                            operation.id.as_str(),
                            "components allow 64 files per direction, 128-byte slots and 255-byte media types",
                        );
                    }
                }
            }
        }
        for need in &host {
            if component != (need.capability == HostCapability::SecureRandom) {
                problems.push(
                    "manifest-not-allowed",
                    "host",
                    format!("{} is not available to this entry point", need.capability),
                );
            }
        }
        match (id, version) {
            (Some(id), Some(version)) => problems.into_result(Self {
                id,
                name,
                version,
                description,
                license,
                homepage,
                issues,
                settings,
                protocol,
                target,
                entry,
                limits,
                operations,
                host,
                plugins,
            }),
            _ => Err(problems),
        }
    }
}

/// # Errors
/// Nothing else in an unknown format can be judged, so that ends the reading.
fn read_format(top: &mut Fields<'_>, problems: &mut Problems) -> Result<(), Problems> {
    match top.get("format").map(Value::as_integer) {
        Some(Some(FORMAT)) => {}
        Some(Some(other)) => {
            return Err(Problems::one(
                "format-unknown",
                "format",
                format!(
                    "format {other} is not supported by this RustHost; it knows format {FORMAT}"
                ),
            ));
        }
        Some(None) => problems.push("manifest-type", "format", "must be a whole number"),
        None => top.missing("format", &FORMAT.to_string(), problems),
    }
    Ok(())
}

fn web_address(
    fields: &mut Fields<'_>,
    key: &'static str,
    problems: &mut Problems,
) -> Option<String> {
    let address = fields.text(key, problems)?;
    if !address.starts_with("https://") {
        problems.push(
            "manifest-value",
            fields.place(key),
            "must start with https://",
        );
    }
    Some(address)
}

/// A path in the package that must lie below `folder`.
fn package_path(
    fields: &mut Fields<'_>,
    key: &'static str,
    folder: &str,
    problems: &mut Problems,
) -> Option<String> {
    let path = fields.text(key, problems)?;
    if !path.starts_with(folder) {
        problems.push(
            "manifest-value",
            fields.place(key),
            format!("must be a file below {folder}"),
        );
    }
    Some(path)
}

fn read_compatibility(
    top: &mut Fields<'_>,
    packaged: bool,
    problems: &mut Problems,
) -> (Vec<u32>, String) {
    let Some(mut fields) = top.table("compatibility", problems) else {
        top.missing("compatibility", "a table with \"protocol\"", problems);
        return (Vec::new(), String::new());
    };
    let protocol = fields.list("protocol", "a list such as [1]", problems, |value| {
        value
            .as_integer()
            .and_then(|version| u32::try_from(version).ok())
    });
    if protocol.is_empty() {
        fields.missing("protocol", "a list such as [1]", problems);
    }
    let target = if packaged {
        fields.required_text("target", problems)
    } else {
        fields.text("target", problems).unwrap_or_default()
    };
    fields.finish(problems);
    (protocol, target)
}

fn read_entry(top: &mut Fields<'_>, target: &str, problems: &mut Problems) -> EntryPoint {
    if let Some(mut fields) = top.table("component", problems) {
        // Leave [process] unknown so even an empty native fallback fails.
        let module = fields.required_text("module", problems);
        if !module.starts_with("bin/")
            || std::path::Path::new(&module)
                .extension()
                .is_none_or(|extension| extension != "wasm")
        {
            problems.push(
                "manifest-value",
                "component.module",
                "expected a .wasm file under bin/",
            );
        }
        if fields.required_text("interface", problems) != COMPONENT_INTERFACE {
            problems.push(
                "manifest-value",
                "component.interface",
                format!("expected {COMPONENT_INTERFACE}"),
            );
        }
        if !target.is_empty() && target != COMPONENT_TARGET {
            problems.push(
                "target-mismatch",
                "compatibility.target",
                format!("expected {COMPONENT_TARGET}"),
            );
        }
        fields.finish(problems);
        EntryPoint::Component { module }
    } else {
        if target == COMPONENT_TARGET {
            problems.push(
                "target-mismatch",
                "compatibility.target",
                "a portable package requires [component]",
            );
        }
        EntryPoint::Native(read_process(top, problems))
    }
}

fn read_process(top: &mut Fields<'_>, problems: &mut Problems) -> Process {
    let mut process = Process {
        executable: String::new(),
        helpers: Vec::new(),
        lifecycle: Lifecycle::OnDemand,
    };
    let Some(mut fields) = top.table("process", problems) else {
        top.missing("process", "a table with \"executable\"", problems);
        return process;
    };
    match package_path(&mut fields, "executable", "bin/", problems) {
        Some(executable) => process.executable = executable,
        None => fields.missing("executable", "a file below bin/", problems),
    }
    process.helpers = fields.list("helpers", "a list of files below bin/", problems, |value| {
        value
            .as_str()
            .filter(|path| path.starts_with("bin/"))
            .map(str::to_owned)
    });
    if let Some(lifecycle) = fields.parsed("lifecycle", problems) {
        process.lifecycle = lifecycle;
    }
    fields.finish(problems);
    process
}

fn read_operations(
    top: &mut Fields<'_>,
    plugin: Option<&PackageId>,
    lifecycle: Lifecycle,
    problems: &mut Problems,
) -> Vec<Operation> {
    let entries = top.tables("operations", problems);
    if entries.is_empty() {
        top.missing("operations", "at least one [[operations]] entry", problems);
    }
    let mut seen = BTreeSet::new();
    let mut operations = Vec::new();
    for mut fields in entries {
        let id: Option<OperationId> =
            fields.required_parsed("id", "\"<plugin ID>.<name>\"", problems);
        if let (Some(id), Some(plugin)) = (&id, plugin)
            && id.plugin() != plugin
        {
            problems.push_with_fix(
                "operation-namespace",
                fields.place("id"),
                format!("{id} belongs to another plugin"),
                format!("Start it with \"{plugin}.\""),
            );
        }
        if let Some(id) = &id
            && !seen.insert(id.clone())
        {
            problems.push(
                "manifest-duplicate",
                fields.place("id"),
                format!("{id} is listed twice"),
            );
        }
        let kind = fields.required_parsed("kind", "\"request\", \"job\" or \"service\"", problems);
        let since = fields.required_parsed("since", "a version such as \"0.1.0\"", problems);
        let summary = fields.required_text("summary", problems);
        let permission = fields.required_text("permission", problems);
        let callers: BTreeSet<CallerKind> = fields
            .list(
                "callers",
                "a list of \"app\", \"plugin\" or \"operator\"",
                problems,
                |value| value.as_str()?.parse().ok(),
            )
            .into_iter()
            .collect();
        if callers.is_empty() {
            fields.missing(
                "callers",
                "a list of \"app\", \"plugin\" or \"operator\"",
                problems,
            );
        }
        let params = package_path(&mut fields, "params", "schemas/", problems);
        let result = package_path(&mut fields, "result", "schemas/", problems);
        let status = package_path(&mut fields, "status", "schemas/", problems);
        let inputs = read_slots(&mut fields, "inputs", problems);
        let outputs = read_slots(&mut fields, "outputs", problems);
        if let Some(kind) = kind {
            let has = [
                ("params", params.is_some()),
                ("result", result.is_some()),
                ("status", status.is_some()),
                ("inputs", !inputs.is_empty()),
                ("outputs", !outputs.is_empty()),
            ];
            check_kind(&fields, kind, lifecycle, &has, problems);
        }
        fields.finish(problems);
        if let (Some(id), Some(kind), Some(since)) = (id, kind, since) {
            operations.push(Operation {
                id,
                summary,
                permission,
                since,
                kind,
                callers,
                params,
                result,
                status,
                inputs,
                outputs,
            });
        }
    }
    operations
}

/// Which keys each kind of operation needs and allows.
fn check_kind(
    fields: &Fields<'_>,
    kind: OperationKind,
    lifecycle: Lifecycle,
    has: &[(&str, bool)],
    problems: &mut Problems,
) {
    let (needed, allowed): (&[&str], &[&str]) = match kind {
        OperationKind::Request => (&["params", "result"], &[]),
        OperationKind::Job => (&["params", "result"], &["inputs", "outputs"]),
        OperationKind::Service => (&["status"], &[]),
    };
    for (key, present) in has {
        if needed.contains(key) && !present {
            fields.missing(key, "a schema file below schemas/", problems);
        } else if *present && !needed.contains(key) && !allowed.contains(key) {
            problems.push(
                "manifest-not-allowed",
                fields.place(key),
                format!("is not allowed for an operation of kind \"{kind}\""),
            );
        }
    }
    if kind == OperationKind::Service && lifecycle != Lifecycle::Persistent {
        problems.push_with_fix(
            "service-lifecycle",
            fields.place("kind"),
            "a service needs a plugin that keeps running",
            "Set lifecycle = \"persistent\" in [process]",
        );
    }
}

fn read_slots(fields: &mut Fields<'_>, key: &'static str, problems: &mut Problems) -> Vec<Slot> {
    let mut slots: Vec<Slot> = Vec::new();
    for mut entry in fields.tables(key, problems) {
        let name = entry.required_text("slot", problems);
        let valid_name = name
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '-' | '_'));
        if !valid_name {
            problems.push(
                "manifest-value",
                entry.place("slot"),
                "use lowercase a-z, 0-9, hyphens and underscores",
            );
        }
        if slots.iter().any(|slot| slot.name == name) {
            problems.push(
                "manifest-duplicate",
                entry.place("slot"),
                format!("{name} is listed twice"),
            );
        }
        let form = "a list of media types such as [\"image/png\"]";
        let media = entry.list("media", form, problems, |value| {
            value
                .as_str()
                .filter(|media| media.contains('/') && !media.contains(['*', ' ']))
                .map(str::to_owned)
        });
        if media.is_empty() {
            entry.missing("media", form, problems);
        }
        let min = entry.count("min", 1, problems);
        let max = entry.count("max", 1, problems);
        if max == 0 || min > max {
            problems.push(
                "manifest-value",
                entry.place("max"),
                "must be at least 1 and not below min",
            );
        }
        entry.finish(problems);
        slots.push(Slot {
            name,
            media,
            min,
            max,
        });
    }
    slots
}

fn read_host(top: &mut Fields<'_>, problems: &mut Problems) -> Vec<HostRequest> {
    let mut requests: Vec<HostRequest> = Vec::new();
    for mut fields in top.tables("host", problems) {
        let capability = fields.required_parsed("capability", "a host service", problems);
        let required = fields.required_bool("required", problems);
        let reason = fields.required_text("reason", problems);
        if requests
            .iter()
            .any(|request| Some(request.capability) == capability)
        {
            problems.push(
                "manifest-duplicate",
                fields.place("capability"),
                "is listed twice",
            );
        }
        fields.finish(problems);
        if let Some(capability) = capability {
            requests.push(HostRequest {
                capability,
                required,
                reason,
            });
        }
    }
    requests
}

fn read_plugins(
    top: &mut Fields<'_>,
    own: Option<&PackageId>,
    problems: &mut Problems,
) -> Vec<PluginDependency> {
    let mut dependencies: Vec<PluginDependency> = Vec::new();
    for mut fields in top.tables("plugins", problems) {
        let id: Option<PackageId> = fields.required_parsed("id", "a plugin ID", problems);
        let version = fields.required_parsed("version", "a range such as \"^1.2\"", problems);
        let operations = fields.list("operations", "a list of operation IDs", problems, |value| {
            value.as_str()?.parse().ok()
        });
        let required = fields.required_bool("required", problems);
        let reason = fields.required_text("reason", problems);
        let publisher = fields.text("publisher", problems).and_then(|text| {
            PublisherKey::try_from(text)
                .map_err(|message| {
                    problems.push("manifest-value", fields.place("publisher"), message);
                })
                .ok()
        });
        if operations.is_empty() {
            fields.missing("operations", "the operation IDs it calls", problems);
        } else if operations.iter().collect::<BTreeSet<_>>().len() != operations.len() {
            problems.push(
                "manifest-duplicate",
                fields.place("operations"),
                "an operation is listed twice",
            );
        }
        if let Some(id) = &id {
            if Some(id) == own {
                problems.push(
                    "dependency-cycle",
                    fields.place("id"),
                    "a plugin cannot depend on itself",
                );
            }
            if operations
                .iter()
                .any(|operation: &OperationId| operation.plugin() != id)
            {
                problems.push(
                    "operation-namespace",
                    fields.place("operations"),
                    format!("every operation must start with \"{id}.\""),
                );
            }
            if dependencies.iter().any(|dependency| dependency.id == *id) {
                problems.push(
                    "manifest-duplicate",
                    fields.place("id"),
                    format!("{id} is listed twice"),
                );
            }
        }
        fields.finish(problems);
        if let (Some(id), Some(version)) = (id, version) {
            dependencies.push(PluginDependency {
                id,
                version,
                operations,
                required,
                reason,
                publisher,
            });
        }
    }
    dependencies
}
