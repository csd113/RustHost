//! A compact text snapshot an operator can paste into a support request.

use std::{fmt::Write as _, path::Path};

use super::site;
use crate::{
    config::Config,
    runtime::status::{ListenerStatus, RuntimeStatus},
    server::plan::ListenerPlan,
    storage::{display::display_path, layout},
    version,
};

pub fn collect(
    config: &Config,
    status: &RuntimeStatus,
    data_dir: &Path,
    settings_path: Option<&Path>,
) -> String {
    let mut text = String::with_capacity(512);
    let _ = writeln!(text, "{}", version::product_version_line());
    let mode = if config.console.interactive {
        "interactive"
    } else {
        "headless"
    };
    let _ = writeln!(text, "Mode: {mode}");
    for plan in ListenerPlan::for_config(config) {
        let label = plan.role.label();
        let _ = match status.listener(plan.role) {
            ListenerStatus::Listening(bound) => writeln!(text, "{label}: listening on {bound}"),
            ListenerStatus::Failed(reason) => writeln!(text, "{label}: failed ({reason})"),
            ListenerStatus::Inactive
            | ListenerStatus::Starting
            | ListenerStatus::Draining
            | ListenerStatus::Stopped => {
                writeln!(
                    text,
                    "{label}: not listening (requested {})",
                    plan.requested
                )
            }
        };
    }
    let _ = writeln!(
        text,
        "Site root: {}",
        display_path(&layout::site_root(data_dir, config))
    );
    if let Some(site) = &status.site {
        let _ = writeln!(text, "Active site: {} files", site.file_count);
    }
    let _ = writeln!(
        text,
        "Runtime path: {}",
        display_path(&layout::runtime_root(data_dir))
    );
    let log = data_dir.join(&config.logging.file);
    let _ = if config.logging.enabled {
        writeln!(text, "Logs: {}", display_path(&log))
    } else {
        writeln!(text, "Logs: disabled")
    };
    let _ = writeln!(text, "Tor: {}", status.tor);
    let _ = writeln!(text, "Favicon: {}", site::favicon_label(config, data_dir));
    if let Some(settings_path) = settings_path {
        let _ = writeln!(text, "Settings: {}", display_path(settings_path));
    }
    text
}
