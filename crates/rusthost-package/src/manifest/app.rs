//! `app.toml`.

use std::{fmt, str::FromStr};

use semver::Version;
use serde::{Deserialize, Serialize};
use toml::Table;

use super::{
    PluginDependency,
    fields::Fields,
    named_values, package_path, read_format, read_plugins,
    routes::{METHODS, Route, RoutePath, is_name},
    web_address,
};
use crate::{
    id::PackageId,
    problem::Problems,
    units::{parse_duration_ms, parse_size},
};

/// Name of the manifest of an application.
pub const APP_MANIFEST: &str = "app.toml";

/// The host API of this version, as major and minor.
pub const HOST_API: (u32, u32) = (1, 0);

const DEFAULT_MAX_BODY: u64 = 1024 * 1024;

named_values! {
    /// A service of the host that an application needs approval for.
    AppCapability {
        /// Its own `SQLite` database.
        Database = "database",
        /// Its own private file store and uploads.
        Files = "files",
        /// Password hashing, visitor sessions and rate limits.
        Sessions = "sessions",
        /// Background and scheduled calls of its handler.
        Tasks = "tasks",
    }
}

impl AppCapability {
    /// The sentence an operator approves.
    #[must_use]
    pub const fn permission(self) -> &'static str {
        match self {
            Self::Database => "Keep a private database",
            Self::Files => "Store private files and accept uploads",
            Self::Sessions => "Sign visitors in and count their attempts",
            Self::Tasks => "Run in the background and on a schedule",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CapabilityRequest {
    pub capability: AppCapability,
    pub required: bool,
    pub reason: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Task {
    pub name: String,
    /// Milliseconds between runs of a scheduled task.
    pub every: Option<u64>,
}

/// How files below `public/` are served.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Public {
    pub index: String,
    pub not_found: Option<String>,
    pub spa: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppManifest {
    pub id: PackageId,
    pub name: String,
    pub version: Version,
    pub description: Option<String>,
    pub license: Option<String>,
    pub homepage: Option<String>,
    /// GitHub owner/repository or the HTTPS catalogue approved at install.
    pub update_source: Option<String>,
    /// Private handler selector for the pre-commit startup check.
    pub readiness: Option<String>,
    /// Settings schema file inside the application.
    pub settings: Option<String>,
    /// The handler component. Without it the application is static.
    pub module: Option<String>,
    pub public: Public,
    pub routes: Vec<Route>,
    /// The highest migration number.
    pub schema: Option<u32>,
    pub tasks: Vec<Task>,
    /// With the ones that `[database]` and `[[tasks]]` imply.
    pub capabilities: Vec<CapabilityRequest>,
    pub plugins: Vec<PluginDependency>,
}

impl AppManifest {
    /// # Errors
    /// Lists every problem found.
    pub fn parse(text: &str) -> Result<Self, Problems> {
        let table: Table = text.parse().map_err(|error: toml::de::Error| {
            Problems::one("manifest-syntax", APP_MANIFEST, error.to_string())
        })?;
        let mut problems = Problems::new();
        let mut top = Fields::new(&table, String::new());
        read_format(&mut top, &mut problems)?;
        let id: Option<PackageId> = top.required_parsed("id", "an ID", &mut problems);
        let name = top.required_text("name", &mut problems);
        let version = top.required_parsed("version", "a version such as \"1.2.0\"", &mut problems);
        let description = top.text("description", &mut problems);
        let license = top.text("license", &mut problems);
        let homepage = web_address(&mut top, "homepage", &mut problems);
        let update_source = top.text("update_source", &mut problems);
        if update_source
            .as_deref()
            .is_some_and(|source| !valid_source(source))
        {
            problems.push("manifest-value", "update_source", "expected owner/repo or an HTTPS catalogue.json URL without credentials, query or fragment");
        }
        let readiness = top.text("readiness", &mut problems);
        if readiness.as_deref().is_some_and(|name| !is_name(name)) {
            problems.push(
                "manifest-value",
                "readiness",
                "expected a handler selector like check-startup",
            );
        }
        let settings = package_path(&mut top, "settings", "schemas/", &mut problems);
        let module = read_runtime(&mut top, &mut problems);
        let public = read_public(&mut top, &mut problems);
        let routes = read_routes(&mut top, &mut problems);
        let schema = read_database(&mut top, &mut problems);
        let tasks = read_tasks(&mut top, &mut problems);
        let mut capabilities = read_capabilities(&mut top, &mut problems);
        let plugins = read_plugins(&mut top, id.as_ref(), &mut problems);
        let has_runtime = top.get("runtime").is_some();
        for (key, is_used) in [
            ("readiness", readiness.is_some()),
            ("routes", !routes.is_empty()),
            ("database", schema.is_some()),
            ("tasks", !tasks.is_empty()),
        ] {
            if is_used && !has_runtime {
                problems.push_with_fix(
                    "runtime-missing",
                    key,
                    "needs a handler",
                    "Add [runtime] with type, api and module",
                );
            }
        }
        for (capability, is_used, reason) in [
            (AppCapability::Database, schema.is_some(), "a database"),
            (AppCapability::Tasks, !tasks.is_empty(), "background tasks"),
        ] {
            let is_listed = capabilities
                .iter()
                .any(|request| request.capability == capability);
            if is_used && !is_listed {
                capabilities.push(CapabilityRequest {
                    capability,
                    required: true,
                    reason: format!("The application has {reason}"),
                });
            }
        }
        top.finish(&mut problems);
        match (id, version) {
            (Some(id), Some(version)) => problems.into_result(Self {
                id,
                name,
                version,
                description,
                license,
                homepage,
                update_source,
                readiness,
                settings,
                module,
                public,
                routes,
                schema,
                tasks,
                capabilities,
                plugins,
            }),
            _ => Err(problems),
        }
    }

    #[must_use]
    pub fn task(&self, name: &str) -> Option<&Task> {
        self.tasks.iter().find(|task| task.name == name)
    }
}

fn valid_source(source: &str) -> bool {
    let name = |part: &str| {
        !part.is_empty()
            && !part.starts_with('.')
            && part
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || b"-_.".contains(&c))
    };
    if source.len() > 1024 {
        return false;
    }
    let Some(url) = source.strip_prefix("https://") else {
        return source
            .split_once('/')
            .is_some_and(|(owner, repo)| name(owner) && name(repo));
    };
    let Some((authority, path)) = url.split_once('/') else {
        return false;
    };
    let host = match authority.split_once(':') {
        None => authority,
        Some((host, port)) if port.parse::<u16>().is_ok_and(|port| port > 0) => host,
        Some(_) => return false,
    };
    host.split('.').all(name)
        && std::path::Path::new(path)
            .extension()
            .is_some_and(|ext| ext.eq_ignore_ascii_case("json"))
        && path.split('/').all(name)
}

fn read_runtime(top: &mut Fields<'_>, problems: &mut Problems) -> Option<String> {
    let mut fields = top.table("runtime", problems)?;
    match fields.required_text("type", problems).as_str() {
        // Missing or of a wrong type, which is reported already.
        "" | "wasm" => {}
        "javascript" => {
            // The other keys of such a runtime are not known here.
            problems.push(
                "runtime-unavailable",
                fields.place("type"),
                "this application needs a runtime that is not installed",
            );
            return None;
        }
        _ => problems.push("manifest-value", fields.place("type"), "must be \"wasm\""),
    }
    let api = fields.required_text("api", problems);
    if !api.is_empty() {
        check_api(&fields, &api, problems);
    }
    let module = package_path(&mut fields, "module", "handlers/", problems);
    match &module {
        None => fields.missing("module", "a .wasm file below handlers/", problems),
        Some(module)
            if std::path::Path::new(module)
                .extension()
                .is_none_or(|extension| extension != "wasm") =>
        {
            problems.push(
                "manifest-value",
                fields.place("module"),
                "must be a .wasm file",
            );
        }
        Some(_) => {}
    }
    fields.finish(problems);
    module
}

fn check_api(fields: &Fields<'_>, api: &str, problems: &mut Problems) {
    let (major, minor) = HOST_API;
    let wanted = api
        .split_once('.')
        .and_then(|(major, minor)| Some((major.parse::<u32>().ok()?, minor.parse::<u32>().ok()?)));
    match wanted {
        None => problems.push(
            "manifest-value",
            fields.place("api"),
            "must be a version such as \"1.0\"",
        ),
        Some(wanted) if wanted.0 != major || wanted.1 > minor => problems.push(
            "api-unsupported",
            fields.place("api"),
            format!("this RustHost provides host API {major}.{minor}, not {api}"),
        ),
        Some(_) => {}
    }
}

fn read_public(top: &mut Fields<'_>, problems: &mut Problems) -> Public {
    let mut public = Public {
        index: "index.html".to_owned(),
        not_found: None,
        spa: false,
    };
    let Some(mut fields) = top.table("public", problems) else {
        return public;
    };
    if let Some(index) = fields.text("index", problems) {
        if index.contains(['/', '\\']) || index.starts_with('.') {
            problems.push(
                "manifest-value",
                fields.place("index"),
                "must be a file name",
            );
        }
        public.index = index;
    }
    public.not_found = fields.text("not_found", problems);
    if let Some(page) = &public.not_found
        && page
            .split('/')
            .any(|part| part.is_empty() || part.starts_with('.'))
    {
        problems.push(
            "manifest-value",
            fields.place("not_found"),
            "must be a file below public/, without public/ in front",
        );
    }
    public.spa = fields.flag("spa", problems);
    fields.finish(problems);
    public
}

/// The name of an entry, which no earlier entry may have.
fn read_name(fields: &mut Fields<'_>, seen: &mut Vec<String>, problems: &mut Problems) -> String {
    let name = fields.required_text("name", problems);
    if !name.is_empty() && !is_name(&name) {
        problems.push(
            "manifest-value",
            fields.place("name"),
            "use 1 to 64 lowercase a-z, 0-9, hyphens and underscores",
        );
    }
    if seen.contains(&name) {
        problems.push(
            "manifest-duplicate",
            fields.place("name"),
            format!("{name} is listed twice"),
        );
    }
    seen.push(name.clone());
    name
}

fn read_routes(top: &mut Fields<'_>, problems: &mut Problems) -> Vec<Route> {
    let mut routes: Vec<Route> = Vec::new();
    let mut names = Vec::new();
    for mut fields in top.tables("routes", problems) {
        let name = read_name(&mut fields, &mut names, problems);
        let path: Option<RoutePath> =
            fields.required_parsed("path", "a path such as \"/api/jobs/{id}\"", problems);
        let form = "a list of \"GET\", \"POST\", \"PUT\", \"PATCH\" or \"DELETE\"";
        let methods = fields.list("methods", form, problems, |value| {
            value
                .as_str()
                .filter(|method| METHODS.contains(method))
                .map(str::to_owned)
        });
        if methods.is_empty() {
            fields.missing("methods", form, problems);
        }
        let max_body = fields
            .text("max_body", problems)
            .map_or(Ok(DEFAULT_MAX_BODY), |text| parse_size(&text))
            .unwrap_or_else(|error| {
                problems.push("manifest-value", fields.place("max_body"), error);
                DEFAULT_MAX_BODY
            });
        let cross_origin = fields.flag("cross_origin", problems);
        if let Some(path) = path {
            let route = Route {
                name,
                path,
                methods,
                max_body,
                cross_origin,
            };
            if let Some(other) = routes.iter().find(|other| other.is_ambiguous_with(&route)) {
                problems.push(
                    "route-ambiguous",
                    fields.place("path"),
                    format!(
                        "{} matches the same requests as the route {}",
                        route.path, other.name
                    ),
                );
            }
            routes.push(route);
        }
        fields.finish(problems);
    }
    routes
}

fn read_database(top: &mut Fields<'_>, problems: &mut Problems) -> Option<u32> {
    let mut fields = top.table("database", problems)?;
    let provider = fields.required_text("provider", problems);
    if !provider.is_empty() && provider != "sqlite" {
        problems.push(
            "manifest-value",
            fields.place("provider"),
            "must be \"sqlite\"",
        );
    }
    let form = "the highest migration number";
    if fields.get("schema").is_none() {
        fields.missing("schema", form, problems);
    }
    let schema = fields.count("schema", 0, problems);
    fields.finish(problems);
    Some(schema)
}

fn read_tasks(top: &mut Fields<'_>, problems: &mut Problems) -> Vec<Task> {
    let mut names = Vec::new();
    let mut tasks = Vec::new();
    for mut fields in top.tables("tasks", problems) {
        let name = read_name(&mut fields, &mut names, problems);
        let every = fields.text("every", problems).and_then(|text| {
            parse_duration_ms(&text)
                .and_then(|every| {
                    if every == 0 {
                        Err("must be greater than zero".to_owned())
                    } else {
                        Ok(every)
                    }
                })
                .map_err(|error| problems.push("manifest-value", fields.place("every"), error))
                .ok()
        });
        fields.finish(problems);
        tasks.push(Task { name, every });
    }
    tasks
}

fn read_capabilities(top: &mut Fields<'_>, problems: &mut Problems) -> Vec<CapabilityRequest> {
    let mut requests: Vec<CapabilityRequest> = Vec::new();
    for mut fields in top.tables("capabilities", problems) {
        let place = fields.place("name");
        let name = fields.required_text("name", problems);
        let required = fields.required_bool("required", problems);
        let reason = fields.required_text("reason", problems);
        fields.finish(problems);
        if name == "outbound-http" {
            // Optional: the application works without it, and never gets it.
            if required {
                problems.push(
                    "capability-unavailable",
                    place,
                    "this RustHost does not provide outbound-http; the name is reserved",
                );
            }
            continue;
        }
        match name.parse::<AppCapability>() {
            Ok(capability)
                if requests
                    .iter()
                    .any(|request| request.capability == capability) =>
            {
                problems.push("manifest-duplicate", place, "is listed twice");
            }
            Ok(capability) => requests.push(CapabilityRequest {
                capability,
                required,
                reason,
            }),
            Err(_) if name.is_empty() => {}
            Err(error) => problems.push("manifest-value", place, error),
        }
    }
    requests
}
