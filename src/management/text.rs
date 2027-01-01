//! Management answers as plain text, for every text interface.

use std::fmt::Write as _;

use rusthost_package::{signature::PublisherKey, units::format_size};
use rusthost_plugin::protocol::{ServiceState, Status};
use serde_json::Value;

use super::{
    AdminState, AdminView, AvailablePlugin, CallAnswer, Change, DependencyView, Dependent,
    InstallResult, JobView, Overview, PackageView, Plan, PlanItem, PluginDetails, PluginState,
    PluginView, Response, SettingView, SourceCheck, SourceView, TorState, TorView, Usage, show_cpu,
    show_key, show_memory,
};

/// Of what a plugin reports about itself, for text interfaces.
const MAX_REPORTED_FIELDS: usize = 32;
const MAX_REPORTED_CHARS: usize = 200;

/// Text from plugins and publishers must not control the terminal.
#[must_use]
pub fn printable(text: &str) -> String {
    text.chars()
        .filter(|c| *c == '\n' || !c.is_control())
        .collect()
}

macro_rules! line {
    ($out:expr) => { $out.push('\n') };
    ($out:expr, $($format:tt)+) => {{
        // Writing to a string cannot fail.
        let _ = writeln!($out, $($format)+);
    }};
}

#[must_use]
pub fn response(response: &Response) -> String {
    let text = match response {
        Response::Done => "Done.\n".to_owned(),
        Response::Overview(overview) => list(overview),
        Response::Plugin(details) => plugin(details),
        Response::Available(plugins) => available(plugins),
        Response::Plan(plan) => self::plan(plan),
        Response::Installed(results) => installed(results),
        Response::Dependents(plugins) => dependents(plugins),
        Response::Settings(settings) => self::settings(settings),
        Response::Saved { restart_needed } => if *restart_needed {
            "Saved. Restart the plugin to apply all changes.\n"
        } else {
            "Done.\n"
        }
        .to_owned(),
        Response::Answer(answer) => self::answer(answer),
        Response::Jobs(jobs) => self::jobs(jobs),
        Response::Sources(sources) => self::sources(sources),
        Response::Checked(checks) => checked(checks),
        Response::Usage(usage) => self::usage(usage),
        Response::Report(report) => report.clone(),
        Response::Tor(view) => tor_with_advice(view),
        Response::Admin(view) => admin(view),
        Response::App(view) => super::app_text::view(view),
        Response::AppPlan(plan) => super::app_text::plan(plan),
        Response::AppChanged(aside) => super::app_text::changed(aside.as_ref()),
        Response::KeptAppData(kept) => super::app_text::kept(kept),
        Response::Authorized { approval: _ } => "Confirmed.\n".to_owned(),
    };
    printable(&text)
}

fn list(overview: &Overview) -> String {
    let mut out = String::new();
    if overview.plugins.is_empty() {
        line!(out, "No plugins are installed.");
    }
    for plugin in &overview.plugins {
        line!(
            out,
            "{:<28} {:<12} {:<12} {}",
            plugin.id.as_str(),
            plugin.version.to_string(),
            plugin.state.label(),
            plugin.trust
        );
        match &plugin.message {
            Some(message) if is_own_message(plugin) => {
                line!(out, "    says: {}", one_line(message));
            }
            Some(message) => line!(out, "    {message}"),
            None => {}
        }
        if let Some(update) = &plugin.update {
            line!(out, "    version {update} is available");
        }
    }
    for found in &overview.found {
        line!(out);
        match &found.package {
            Ok((id, version)) => {
                line!(out, "Found, not installed: {id} {version}");
                line!(
                    out,
                    "    rusthost-engine plugin install {}",
                    found.path.display()
                );
            }
            Err(problem) => {
                line!(out, "Found, but not valid: {}", found.path.display());
                line!(out, "    {problem}");
            }
        }
    }
    out
}

#[must_use]
pub fn admin(view: &AdminView) -> String {
    let mut out = String::new();
    match (&view.state, &view.url) {
        (_, Some(url)) => line!(out, "Administration page: {url}"),
        (AdminState::Failed, _) => line!(out, "Administration page: not available"),
        (AdminState::Starting, _) => line!(out, "Administration page: starting"),
        _ => line!(
            out,
            "Administration page: off. RustHost does not run, or [admin] enabled = false."
        ),
    }
    if let Some(problem) = &view.problem {
        line!(out, "    {problem}");
    }
    match &view.username {
        Some(username) => line!(out, "Username: {username}"),
        None => line!(
            out,
            "The account cannot be read. Replace it: rusthost-engine admin set-login <username>"
        ),
    }
    if view.factory_password {
        line!(
            out,
            "The password is still the factory one, admin. It works on this computer only.\n\
             A new one is recommended: rusthost-engine admin set-login <username>"
        );
    }
    out
}

#[must_use]
pub fn updates(overview: &Overview) -> String {
    let mut out = String::new();
    for plugin in &overview.plugins {
        if let Some(update) = &plugin.update {
            line!(out, "{}: {} → {update}", plugin.id, plugin.version);
        }
    }
    if out.is_empty() {
        line!(out, "No updates for the installed plugins.");
    } else {
        line!(out, "Install them with: rusthost-engine plugin update");
    }
    out
}

fn dependencies(out: &mut String, dependencies: &[DependencyView]) {
    for need in dependencies {
        let kind = if need.required {
            "required"
        } else {
            "optional"
        };
        let mut state = need.state.clone();
        if let Some(version) = &need.version {
            let _ = write!(state, ": {version}");
        }
        if let Some(source) = &need.source {
            let _ = write!(state, " from {source}");
        }
        if let Some(size) = need.size {
            let _ = write!(state, ", {}", size_text(size));
        }
        line!(
            out,
            "    {} {} for {} ({kind}): {state}",
            need.id,
            need.requirement,
            need.by
        );
        if let Some(key) = &need.publisher {
            line!(out, "        Approved publisher for calls: {key}");
        }
        line!(out, "        {}", need.reason);
    }
}

/// Whether the message comes from the plugin. `RustHost` has something to say
/// only in the other states.
const fn is_own_message(view: &PluginView) -> bool {
    matches!(
        view.state,
        PluginState::Idle | PluginState::Starting | PluginState::Running | PluginState::Stopping
    )
}

/// What a persistent plugin says about itself. Nothing here has checked it, so
/// it must not look like something `RustHost` knows.
fn reported(out: &mut String, view: &PluginView, status: &Status, shown: Option<&str>) {
    let state = match status.state {
        ServiceState::Starting => "starting",
        ServiceState::Ready => "ready",
        ServiceState::Degraded => "degraded",
        ServiceState::Failed => "failed",
    };
    let when = if view.state == PluginState::Running {
        ""
    } else {
        "; its last report"
    };
    line!(
        out,
        "Reports:    {state} (says the plugin, not checked{when})"
    );
    let message = status.message.as_deref().map_or_default(one_line);
    let is_shown = shown.is_some_and(|shown| shown.contains(&message));
    if !message.is_empty() && !is_shown {
        line!(out, "            {message}");
    }
    match &status.data {
        Some(Value::Object(fields)) => {
            for (name, value) in fields.iter().take(MAX_REPORTED_FIELDS) {
                line!(out, "            {}: {}", one_line(name), value_text(value));
            }
            if fields.len() > MAX_REPORTED_FIELDS {
                line!(out, "            and more, with --json");
            }
        }
        Some(value) => line!(out, "            {}", value_text(value)),
        None => {}
    }
}

fn value_text(value: &Value) -> String {
    value
        .as_str()
        .map_or_else(|| one_line(&value.to_string()), one_line)
}

/// Reported text must not add lines that look like ours.
fn one_line(text: &str) -> String {
    let mut line: String = text
        .chars()
        .take(MAX_REPORTED_CHARS)
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect();
    if text.chars().nth(MAX_REPORTED_CHARS).is_some() {
        line.push('…');
    }
    line
}

fn file_grants(out: &mut String, operation: &crate::plugins::views::OperationView) {
    for input in &operation.inputs {
        line!(out, "        Input: {input}");
    }
    for output in &operation.outputs {
        line!(out, "        Output: {output}");
    }
}

#[must_use]
pub fn plugin(details: &PluginDetails) -> String {
    let view = &details.plugin;
    let mut out = String::new();
    line!(out, "{} {} ({})", view.name, view.version, view.id);
    line!(out, "{}", details.description);
    line!(out);
    line!(out, "State:      {}", view.state.label());
    // The plugin's own message is shown as such below.
    let message = view.message.as_deref().filter(|_| !is_own_message(view));
    if let Some(message) = message {
        line!(out, "            {message}");
    }
    if let Some(status) = &details.status {
        reported(&mut out, view, status, message);
    }
    line!(out, "Target:     {}", details.target);
    if let Some(interface) = &details.component_interface {
        line!(out, "Interface:  {interface}");
    }
    if let Some(error) = &details.last_failure {
        line!(out, "Last failure: {error}");
    }
    line!(out, "Lifecycle:  {}", details.lifecycle);
    line!(out, "Publisher:  {}", view.trust);
    if let Some(key) = &view.publisher {
        line!(out, "            {key}");
    }
    line!(out, "Source:     {}", view.source);
    line!(out, "Licence:    {}", details.license);
    line!(out, "Size:       {}", size_text(details.size));
    if let Some(update) = &view.update {
        line!(out, "Update:     {update} is available");
    }
    if let Some(homepage) = &details.homepage {
        line!(out, "Homepage:   {homepage}");
    }
    if let Some(issues) = &details.issues {
        line!(out, "Issues:     {issues}");
    }
    line!(
        out,
        "Calls:      {} succeeded, {} failed, {} cancelled; {} restarts",
        details.counts.succeeded,
        details.counts.failed,
        details.counts.cancelled,
        details.restarts
    );
    line!(out, "\nOperations:");
    for operation in &details.operations {
        line!(out, "    {} ({})", operation.id, operation.kind);
        line!(out, "        {}", operation.summary);
        file_grants(&mut out, operation);
    }
    for host in &details.withheld {
        line!(out, "\nHost service {host} was not approved");
    }
    for host in &details.host {
        line!(out, "\nMay use the host service {host}");
    }
    if !details.dependencies.is_empty() {
        line!(out, "\nUses:");
        dependencies(&mut out, &details.dependencies);
    }
    if !details.dependents.is_empty() {
        line!(out);
        out.push_str(&dependents(&details.dependents));
    }
    out
}

impl TorState {
    /// A few words for the operator.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::NotInstalled => "not installed",
            Self::Disabled => "stopped, the plugin is disabled",
            Self::Stopped => "stopped, RustHost is not running it",
            Self::Starting => "starting",
            Self::Bootstrapping => "bootstrapping, connecting to Tor",
            Self::Publishing => "publishing the site",
            Self::Published => "published",
            Self::Reconnecting => "reconnecting",
            Self::Running => "running, without a known status",
            Self::Stopping => "stopping",
            Self::Failed => "failed",
        }
    }
}

/// How Tor hosting is doing, as far as the plugin tells.
#[must_use]
pub fn tor(view: &TorView) -> String {
    let mut out = String::new();
    let percent = view
        .percent
        .filter(|_| view.state == TorState::Bootstrapping)
        .map_or_else(String::new, |percent| format!(" ({percent}%)"));
    line!(out, "Tor hosting: {}{percent}", view.state.label());
    if let Some(address) = &view.onion_address {
        let note = match view.state {
            TorState::Published => "",
            TorState::Reconnecting | TorState::Running => " (may not work at the moment)",
            _ => " (does not work yet)",
        };
        line!(out, "Address:     http://{address}{note}");
    }
    if let Some(message) = &view.message {
        line!(out, "Message:     {}", one_line(message));
    }
    if let Some(version) = &view.version {
        let enabled = if view.enabled { "enabled" } else { "disabled" };
        line!(out, "Plugin:      {} {version}, {enabled}", view.plugin);
    }
    if let Some(trust) = &view.trust {
        line!(out, "Publisher:   {trust}");
    }
    if view.onion_address.is_some() {
        line!(
            out,
            "\nThe plugin reports this. RustHost has not visited the address."
        );
    }
    out
}

fn tor_with_advice(view: &TorView) -> String {
    let mut out = tor(view);
    line!(out);
    if view.state == TorState::NotInstalled {
        line!(
            out,
            "Your site needs no Tor. To add it: rusthost-engine tor install"
        );
    } else {
        line!(
            out,
            "Settings, updates and more: rusthost-engine plugin show {}",
            view.plugin
        );
    }
    out
}

#[must_use]
pub fn dependents(plugins: &[Dependent]) -> String {
    let mut out = String::new();
    if plugins.is_empty() {
        line!(out, "No application or plugin uses it.");
        return out;
    }
    line!(out, "Used by:");
    for plugin in plugins {
        let effect = if plugin.required {
            "will not work without it"
        } else {
            "loses a feature without it"
        };
        let state = if plugin.enabled { "" } else { " (disabled)" };
        line!(out, "    {}{state}: {effect}", plugin.label());
        for operation in &plugin.operations {
            line!(out, "        {operation}");
        }
    }
    out
}

fn available(plugins: &[AvailablePlugin]) -> String {
    let mut out = String::new();
    if plugins.is_empty() {
        line!(
            out,
            "No catalogue has been downloaded. Run: rusthost-engine plugin check-updates"
        );
    }
    for plugin in plugins {
        let version = plugin
            .version
            .as_ref()
            .map_or_else(|| "not for this computer".to_owned(), ToString::to_string);
        let installed = plugin
            .installed
            .as_ref()
            .map_or_else(String::new, |version| format!(" (installed: {version})"));
        line!(out, "{:<28} {version}{installed}", plugin.id.as_str());
        line!(out, "    {}", plugin.summary);
        line!(out, "    {}, from {}", plugin.trust, plugin.source);
        for note in plugin.notes.lines() {
            line!(out, "    | {note}");
        }
    }
    out
}

/// What the operator is about to allow.
#[must_use]
pub fn plan(plan: &Plan) -> String {
    let mut out = String::new();
    for item in &plan.items {
        let change = match &item.change {
            Change::Install => "Install".to_owned(),
            Change::Update { from } => format!("Update from {from}:"),
            Change::Downgrade { from } => format!("DOWNGRADE from {from}:"),
            Change::Reinstall => "Install again:".to_owned(),
        };
        line!(out, "{change} {} {} ({})", item.name, item.version, item.id);
        line!(out, "    {}", item.description);
        line!(out, "  Publisher: {}", item.trust);
        if let Some(key) = &item.publisher {
            line!(out, "             {key}");
        }
        line!(
            out,
            "  From {}, for {}, {} installed, {}",
            item.source,
            item.target,
            size_text(item.size),
            item.lifecycle
        );
        line!(out, "  It can:");
        for operation in &item.operations {
            let new = if operation.new && item.change != Change::Install {
                " (new)"
            } else {
                ""
            };
            line!(
                out,
                "    - {}{new}  [{}]",
                operation.permission,
                operation.id
            );
            file_grants(&mut out, operation);
        }
        for host in &item.host {
            let kind = if host.required {
                "required"
            } else {
                "optional, refuse with --without"
            };
            line!(out, "    - {} [{}, {kind}]", host.reason, host.capability);
        }
        for call in &item.calls {
            line!(out, "    - call {call}");
        }
        for warning in &item.warnings {
            line!(out, "  Note: {warning}.");
        }
        if item.is_downgrade() || !item.affected.is_empty() {
            affected(&mut out, item);
        }
        for setting in &item.rejected_settings {
            line!(out, "  Setting that must be changed first: {setting}");
        }
        for note in item.notes.iter().flat_map(|notes| notes.lines()) {
            line!(out, "  | {note}");
        }
        line!(out);
    }
    if !plan.dependencies.is_empty() {
        line!(out, "Dependencies (add optional ones with --with ID):");
        dependencies(&mut out, &plan.dependencies);
        line!(out);
    }
    printable(&out)
}

/// What was checked for a replacement, and who else is concerned.
fn affected(out: &mut String, item: &PlanItem) {
    line!(
        out,
        "  Checked: {} {} runs on this computer and with this RustHost.",
        item.id,
        item.version
    );
    if item.affected.is_empty() {
        line!(out, "  No other plugin uses it.");
    }
    for user in &item.affected {
        let state = if user.enabled { "" } else { " (disabled)" };
        let effect = if user.fits {
            "still has what it needs"
        } else {
            "loses a feature because this version is incompatible"
        };
        line!(
            out,
            "  Used by {}{state}, which asks for {}: {effect}",
            user.id,
            user.requirement
        );
    }
    line!(
        out,
        "  If it does not start, RustHost puts back the version, settings and state you have now."
    );
}

/// The question before a source gets another key.
#[must_use]
pub fn key_change(source: &SourceView, old: &PublisherKey, new: &PublisherKey) -> String {
    let mut out = String::new();
    line!(out, "Accept another signing key for {}?", source.name);
    line!(out, "  Key until now: {}", show_key(old));
    line!(out, "  New key:       {}", show_key(new));
    line!(
        out,
        "From then on, catalogues and packages signed with the new key are accepted, also as \
         updates\nof plugins that you installed under the old one from this source or from a file."
    );
    line!(
        out,
        "A revoked old key stays revoked. Nothing is installed now."
    );
    line!(
        out,
        "Compare the new key with one you got from the publisher directly."
    );
    out
}

fn installed(results: &[InstallResult]) -> String {
    let mut out = String::new();
    for result in results {
        let (id, version) = (&result.id, &result.version);
        match (&result.error, &result.note, result.enabled) {
            (Some(error), _, _) => line!(out, "{id} {version} failed: {error}"),
            (None, Some(note), _) => line!(out, "{id} {version} installed, but: {note}"),
            (None, None, true) => line!(out, "{id} {version} installed and enabled"),
            (None, None, false) => line!(out, "{id} {version} installed, not enabled"),
        }
    }
    out
}

pub(crate) fn settings(settings: &[SettingView]) -> String {
    let mut out = String::new();
    for setting in settings {
        let unit = setting
            .unit
            .as_ref()
            .map_or_else(String::new, |unit| format!(" {unit}"));
        let origin = if setting.changed { "" } else { " (default)" };
        line!(out, "{} = {}{unit}{origin}", setting.key, setting.value);
        let about = if setting.description.is_empty() {
            &setting.title
        } else {
            &setting.description
        };
        line!(out, "    {about}");
        if !setting.accepts.is_empty() {
            line!(out, "    accepts: {}", setting.accepts);
        }
        if setting.needs_restart {
            line!(out, "    takes effect after a restart");
        }
        if let Some(problem) = &setting.problem {
            line!(out, "    PROBLEM: {problem}");
        }
    }
    out
}

fn answer(answer: &CallAnswer) -> String {
    let mut out = format!("{:#}\n", answer.result);
    for file in &answer.files {
        line!(out, "Saved {}", file.display());
    }
    out
}

fn jobs(jobs: &[JobView]) -> String {
    let mut out = String::new();
    if jobs.is_empty() {
        line!(out, "No jobs since RustHost was started.");
    }
    for job in jobs {
        let mut text = format!(
            "{:>4}  {:<10} {:<36} {} s",
            job.id,
            job.state.label(),
            job.operation.as_str(),
            job.seconds
        );
        if let Some(stage) = &job.stage {
            let _ = write!(text, "  {stage}");
        }
        if let Some(fraction) = job.fraction {
            let _ = write!(text, " {:.0}%", fraction * 100.0);
        }
        line!(out, "{text}");
        if let Some(error) = &job.error {
            line!(out, "      {error}");
        }
    }
    out
}

fn sources(sources: &[SourceView]) -> String {
    let mut out = String::new();
    for source in sources {
        line!(out, "{}", source.name);
        line!(out, "    {}", source.url);
        if let Some(key) = &source.key {
            line!(out, "    key {key}");
        } else {
            line!(
                out,
                "    Immutable GitHub releases with SHA-256 package checks"
            );
        }
        if let Some(serial) = source.serial {
            let age = source.checked.map_or_else(String::new, |checked| {
                let now = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map_or(0, |now| now.as_secs());
                format!(", checked {} hours ago", now.saturating_sub(checked) / 3600)
            });
            line!(
                out,
                "    catalogue {serial}{age}, {} plugins",
                source.plugins
            );
        }
        if let Some(problem) = &source.problem {
            line!(out, "    {problem}");
        }
        if let Some(error) = &source.refresh_error {
            line!(out, "    Last refresh failed: {error}");
        }
    }
    out
}

fn checked(checks: &[SourceCheck]) -> String {
    let mut out = String::new();
    for check in checks {
        match &check.error {
            None => line!(out, "{}: up to date", check.source),
            Some(error) => line!(out, "{}: {error}", check.source),
        }
    }
    out
}

#[must_use]
pub fn usage(usage: &Usage) -> String {
    let mut out = String::new();
    if !usage.enabled {
        line!(
            out,
            "Monitoring is off. Switch it on with: rusthost-engine plugin monitor ID on"
        );
        return out;
    }
    line!(out, "Last {} seconds; 100% is one core", usage.seconds);
    line!(
        out,
        "CPU:    {} now, {} peak",
        show_cpu(usage.current.cpu),
        show_cpu(usage.peak.cpu)
    );
    line!(
        out,
        "Memory: {} now, {} peak",
        show_memory(usage.current.memory),
        show_memory(usage.peak.memory)
    );
    out
}

#[must_use]
pub fn package(package: &PackageView) -> String {
    let mut out = String::new();
    line!(out, "{} {} ({})", package.name, package.version, package.id);
    line!(out, "{}", package.description);
    line!(out, "Licence:    {}", package.license);
    line!(out, "Target:     {}", package.target);
    if package.target == rusthost_package::manifest::COMPONENT_TARGET {
        line!(
            out,
            "Interface:  {}",
            rusthost_package::manifest::COMPONENT_INTERFACE
        );
    }
    line!(out, "Size:       {}", size_text(package.size));
    line!(out, "Digest:     {}", package.digest);
    line!(out, "Signature:  {}", package.signature);
    line!(out, "Lifecycle:  {}", package.lifecycle);
    line!(out, "Operations:");
    for operation in &package.operations {
        line!(out, "    {} ({})", operation.id, operation.kind);
        line!(out, "        {}", operation.permission);
        file_grants(&mut out, operation);
    }
    for host in &package.host {
        line!(out, "Host service {}: {}", host.capability, host.reason);
    }
    for dependency in &package.dependencies {
        line!(out, "Uses {dependency}");
    }
    line!(
        out,
        "{}",
        package.incompatible.as_ref().map_or_else(
            || "Valid, and runs on this computer.".to_owned(),
            |problem| format!("Valid, but it does not run here: {problem}.")
        )
    );
    printable(&out)
}

/// Sizes in the manifest are exact; these are for reading.
pub(super) fn size_text(bytes: u64) -> String {
    const MIB: u64 = 1024 * 1024;
    match bytes {
        0..=1023 => format_size(bytes),
        1024..MIB => format!("{} KiB", bytes / 1024),
        _ => format!("{} MiB", bytes / MIB),
    }
}
