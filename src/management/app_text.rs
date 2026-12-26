//! The application as plain text.

use std::fmt::Write as _;

use super::{
    AppPlan, AppSummary, AppView, ChangeKind, KeptData, PlannedPackage, SetAside, SiteState,
    packages::{AppPackageView, BuiltPackage},
    show_key,
    text::{printable, size_text},
};

macro_rules! line {
    ($out:expr) => { $out.push('\n') };
    ($out:expr, $($format:tt)+) => {{
        // Writing to a string cannot fail.
        let _ = writeln!($out, $($format)+);
    }};
}

/// What cancelling means, whatever is in the folder.
pub const CANCEL_QUESTION: &str =
    "Stop the application and serve the site folder as a static site?";
pub const PUBLISH_QUESTION: &str = "\
The site folder still holds an application. Its handlers, migrations and assets
become ordinary public files that every visitor can download.
Move the application out of the folder first if anything in it is private.
Make all of these files public?";

/// For a package that only lacks settings.
pub const WAITS_FOR_SETTINGS: &str = "\
The package waits, and the site is as before. Set what is missing, and approve it
within ten minutes:
    rusthost-engine app settings --set <key>=<value>
    rusthost-engine app secret <name>
    rusthost-engine app approve";

/// Why an installed package is not cancelled.
#[must_use]
pub fn needs_removal(app: &AppSummary) -> Option<String> {
    app.package.as_ref()?;
    Some(format!(
        "{0} was installed from a package, so it is not cancelled but removed. That needs the \
         administrator password and keeps its data:\n    rusthost-engine app remove {0}",
        app.id
    ))
}

#[must_use]
pub fn view(view: &AppView) -> String {
    let mut out = String::new();
    line!(out, "Site: {}", view.state.label());
    match view.state {
        SiteState::Empty => {
            line!(
                out,
                "The site folder has no content yet. Put files there, or install an application:"
            );
            line!(out, "    rusthost-engine app install <file.rha>");
        }
        SiteState::Static => {
            line!(out, "The whole site folder is served as plain files.");
        }
        SiteState::AwaitingApproval => {
            line!(
                out,
                "A package is ready to be installed. The site is as before until you approve it:"
            );
            line!(out, "    rusthost-engine app approve");
            line!(out, "    rusthost-engine app cancel");
        }
        SiteState::Requested => {
            line!(out, "Visitors get 503 until you approve or cancel:");
            line!(out, "    rusthost-engine app approve");
            line!(out, "    rusthost-engine app cancel");
        }
        SiteState::Active => {}
        SiteState::Unavailable => {
            line!(
                out,
                "Visitors get 503. RustHost tries again after a reload or restart."
            );
        }
    }
    if let Some(problem) = &view.problem {
        line!(out, "Problem: {problem}");
    }
    if !view.packages_in_site.is_empty() && view.state != SiteState::AwaitingApproval {
        line!(
            out,
            "Package files in the site folder, which are never served: {}",
            view.packages_in_site.join(", ")
        );
    }
    if let Some(app) = &view.app {
        line!(out, "Application: {} {}", app.id, app.version);
        match (&app.package, &app.publisher) {
            (None, _) => line!(out, "Installed from: an unpacked folder"),
            (Some(digest), None) => line!(out, "Installed from: package {digest}, not signed"),
            (Some(digest), Some(key)) => {
                line!(out, "Installed from: package {digest}");
                line!(out, "Publisher: {}", show_key(key));
            }
        }
        if !app.capabilities.is_empty() {
            let names: Vec<_> = app.capabilities.iter().map(ToString::to_string).collect();
            line!(out, "Approved: {}", names.join(", "));
        }
        if !app.plugins.is_empty() {
            let names: Vec<_> = app.plugins.iter().map(ToString::to_string).collect();
            line!(out, "Plugins: {}", names.join(", "));
        }
        line!(out, "Database schema: {}", app.schema);
        line!(out, "Open jobs and tasks: {}", app.jobs);
    }
    if view.manifest_in_site.is_some() {
        out.push_str(&manifest_note());
    }
    out
}

/// For a static site with an `app.toml`.
#[must_use]
pub fn manifest_note() -> String {
    "Note: the site folder has an app.toml. It is served as an ordinary file, like\n\
     everything else in the folder, and starts nothing. To run the application:\n    \
     rusthost-engine app approve\n\
     Do that before you put anything secret into the folder.\n"
        .to_owned()
}

/// What the operator is about to allow.
#[must_use]
pub fn plan(plan: &AppPlan) -> String {
    let mut out = String::new();
    line!(out, "{} {} ({})", plan.name, plan.version, plan.id);
    for text in [&plan.description, &plan.homepage].into_iter().flatten() {
        line!(out, "    {text}");
    }
    if let Some(license) = &plan.license {
        line!(out, "    License: {license}");
    }
    if let Some(package) = &plan.package {
        push_package(&mut out, package);
    } else if let Some(installed) = &plan.installed {
        line!(out, "    Installed package {}", installed.digest);
        if let Some(key) = &installed.publisher {
            line!(out, "    Signed with {}", show_key(key));
        } else {
            line!(out, "    Nobody signed this package");
        }
    } else {
        line!(out, "    Unpacked in the site folder; nobody signed it");
    }
    if !plan.capabilities.is_empty() {
        line!(out);
        line!(out, "It may:");
        for item in &plan.capabilities {
            line!(
                out,
                "    {} [{}{}]",
                item.capability.permission(),
                item.capability,
                optional(item.required)
            );
            line!(out, "        {}", item.reason);
        }
    }
    for plugin in &plan.plugins {
        line!(out);
        line!(
            out,
            "It may use the plugin {} {}{}:",
            plugin.id,
            plugin.needs,
            optional(plugin.required)
        );
        line!(out, "        {}", plugin.reason);
        for (operation, permission) in &plugin.operations {
            let meaning = permission.as_deref().unwrap_or("not known here");
            line!(out, "    {meaning} [{operation}]");
        }
        match (&plugin.installed, &plugin.trust) {
            (Some(version), Some(trust)) => {
                line!(out, "    Installed: {version}, {trust}");
            }
            _ => line!(out, "    Not installed"),
        }
        if let Some(problem) = &plugin.problem {
            line!(out, "    Cannot be used now: {problem}");
        }
    }
    if !plan.routes.is_empty() {
        line!(out);
        line!(out, "It answers:");
        for route in &plan.routes {
            line!(out, "    {} {}", route.methods.join(", "), route.path);
            if route.cross_origin {
                line!(
                    out,
                    "        WARNING: pages of other sites may send requests for a visitor here"
                );
            }
        }
    }
    for task in &plan.tasks {
        if let Some(every) = task.every {
            line!(
                out,
                "It runs {} every {} seconds.",
                task.name,
                every.checked_div(1000).unwrap_or(0)
            );
        }
    }
    line!(out);
    if plan.schema > 0 {
        line!(out, "Its database has schema {}.", plan.schema);
    }
    if plan.keeps_data {
        line!(out, "Data from an earlier activation is used again.");
    }
    line!(
        out,
        "Visitors get only its routes and the files in public/."
    );
    if !plan.problems.is_empty() {
        line!(out);
        line!(out, "It cannot be approved yet:");
        for problem in &plan.problems {
            line!(out, "    {problem}");
        }
    }
    out
}

fn push_package(out: &mut String, package: &PlannedPackage) {
    line!(out, "    Digest: {}", package.digest);
    line!(out, "    Unpacked size: {}", size_text(package.size));
    line!(out, "    Package: {}", package.trust);
    if let Some(key) = &package.publisher {
        line!(out, "    Publisher: {}", show_key(key));
    }
    match (package.kind, &package.from) {
        (ChangeKind::Update, Some(from)) => line!(out, "    Update from {from}"),
        (ChangeKind::Downgrade, Some(from)) => line!(out, "    DOWNGRADE from {from}"),
        _ => {}
    }
    if package.from.is_some() {
        line!(
            out,
            "    New migrations of the database: {}",
            package.migrations
        );
    }
    for (title, items) in [
        ("New permissions:", &package.added),
        ("No longer there:", &package.removed),
        (
            "Set aside in runtime/app/removed, because you added or changed it:",
            &package.edited,
        ),
        ("Note:", &package.warnings),
    ] {
        if !items.is_empty() {
            line!(out);
            line!(out, "{title}");
        }
        for item in items {
            line!(out, "    {item}");
        }
    }
}

/// After the code in the site was replaced.
#[must_use]
pub fn changed(aside: Option<&SetAside>) -> String {
    let mut out = "Done.\n".to_owned();
    if let Some(aside) = aside {
        line!(
            out,
            "These files were added or changed by hand. They are now in {}:",
            aside.folder
        );
        for file in &aside.files {
            line!(out, "    {file}");
        }
    }
    out
}

/// What is lost if it is deleted.
#[must_use]
pub fn kept(all: &[KeptData]) -> String {
    let mut out = String::new();
    if all.is_empty() {
        line!(out, "No removed application has left data here.");
    }
    for data in all {
        let version = data
            .version
            .as_ref()
            .map_or_else(String::new, |version| format!(" (last used by {version})"));
        line!(out, "{}{version}", data.id);
        line!(out, "    Database: {}", size_text(data.database));
        line!(
            out,
            "    Stored files: {}, {}",
            data.files,
            size_text(data.file_bytes)
        );
        let yes = |is: bool| if is { "yes" } else { "no" };
        line!(
            out,
            "    Settings: {}, secrets: {}",
            yes(data.has_settings),
            yes(data.has_secrets)
        );
    }
    out
}

/// A package that is valid.
#[must_use]
pub fn package(package: &AppPackageView) -> String {
    let mut out = String::new();
    line!(out, "{} {} ({})", package.name, package.version, package.id);
    if let Some(description) = &package.description {
        line!(out, "{description}");
    }
    if let Some(license) = &package.license {
        line!(out, "Licence:    {license}");
    }
    line!(
        out,
        "Size:       {} in {} files",
        size_text(package.size),
        package.files
    );
    if let Some(digest) = &package.digest {
        line!(out, "Digest:     {digest}");
    }
    line!(out, "Signature:  {}", package.signature);
    if package.schema > 0 {
        line!(out, "Schema:     {}", package.schema);
    }
    for item in &package.capabilities {
        line!(
            out,
            "It may: {} [{}{}]: {}",
            item.capability.permission(),
            item.capability,
            optional(item.required),
            item.reason
        );
    }
    for (title, items) in [
        ("Uses the plugin", &package.plugins),
        ("Answers", &package.routes),
        ("Runs in the background:", &package.tasks),
    ] {
        for item in items {
            line!(out, "{title} {item}");
        }
    }
    let kind = if package.has_handler {
        "Valid."
    } else {
        "Valid. It has only files, and asks for nothing."
    };
    line!(out, "{kind}");
    printable(&out)
}

#[must_use]
pub fn built(built: &BuiltPackage) -> String {
    let mut out = package(&built.package);
    line!(
        out,
        "Built: {} ({})",
        built.file.display(),
        size_text(built.bytes)
    );
    line!(
        out,
        "It is not signed. To sign it: rusthost-pack sign <file> --key <publisher.key>"
    );
    out
}

const fn optional(required: bool) -> &'static str {
    if required { "" } else { ", optional" }
}
