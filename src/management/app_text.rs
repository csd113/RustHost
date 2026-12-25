//! The application as plain text.

use std::fmt::Write as _;

use super::{AppPlan, AppView, SiteState};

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

#[must_use]
pub fn view(view: &AppView) -> String {
    let mut out = String::new();
    line!(out, "Site: {}", view.state.label());
    match view.state {
        SiteState::Static => {
            line!(out, "The whole site folder is served as plain files.");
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
    if let Some(app) = &view.app {
        line!(out, "Application: {} {}", app.id, app.version);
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
    line!(out, "    Unpacked in the site folder; nobody signed it");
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

const fn optional(required: bool) -> &'static str {
    if required { "" } else { ", optional" }
}
