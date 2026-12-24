use std::{fmt::Write as _, path::Path};

use crate::{
    config::Config,
    console::{ui, viewport::Viewport},
    runtime::status::RuntimeStatus,
    server::plan::ListenerPlan,
    storage::{display::display_path, layout},
};

#[derive(Default)]
pub struct SettingsPage {
    /// Prepared in the background because it reads the site directory.
    pub favicon: Option<String>,
    pub viewport: Viewport,
    diagnostics: Option<String>,
}

impl SettingsPage {
    pub fn set_diagnostics(&mut self, text: String) {
        self.diagnostics = Some(text);
        // It is appended below the settings, possibly outside a short window.
        self.viewport.jump_to_end();
    }
}

pub fn render(
    page: &mut SettingsPage,
    config: &Config,
    status: &RuntimeStatus,
    data_dir: &Path,
    size: (u16, u16),
) -> String {
    let mut body = String::with_capacity(1_536);
    ui::push_header(&mut body, "RustHost Menu / Settings");
    let _ = writeln!(body, "\n{}\n", ui::bold("Runtime Settings"));
    render_settings(&mut body, page, config, status, data_dir);
    if let Some(text) = &page.diagnostics {
        let _ = writeln!(
            body,
            "\n{}",
            ui::dim("Clipboard support unavailable; diagnostics text is shown below.")
        );
        let _ = writeln!(body, "\n{}\n{text}", ui::bold("Diagnostics"));
    }
    body.push('\n');
    page.viewport.compose(
        &body,
        &format!(
            "{}\n[↑↓/jk] Scroll  [R] Refresh  [C] Copy diagnostics  [Esc] Back",
            ui::RULE
        ),
        size,
    )
}

fn render_settings(
    out: &mut String,
    page: &SettingsPage,
    config: &Config,
    status: &RuntimeStatus,
    data_dir: &Path,
) {
    let _ = writeln!(out, "{}", ui::bold("Mode"));
    let _ = writeln!(out, "Data dir:       {}", display_path(data_dir));

    let _ = writeln!(out, "\n{}", ui::bold("Listeners"));
    for plan in ListenerPlan::for_config(config) {
        let address = status.listener(plan.role).bound_addr().map_or_else(
            || format!("not listening (requested {})", plan.requested),
            |bound| bound.to_string(),
        );
        let _ = writeln!(out, "{:<15} {address}", format!("{}:", plan.role.label()));
    }
    let _ = writeln!(
        out,
        "HTTPS setting:  {}",
        ui::enabled_label(config.tls.enabled)
    );
    let _ = writeln!(
        out,
        "Redirect HTTP:  {}",
        ui::enabled_label(config.tls.enabled && config.tls.redirect_http)
    );

    let _ = writeln!(out, "\n{}", ui::bold("Site"));
    let _ = writeln!(
        out,
        "Site root:      {}",
        display_path(&layout::site_root(data_dir, config))
    );
    let _ = writeln!(
        out,
        "Favicon:        {}",
        page.favicon.as_deref().unwrap_or("checking…")
    );

    let _ = writeln!(out, "\n{}", ui::bold("Tor"));
    let _ = writeln!(
        out,
        "Onion service:  {}",
        ui::enabled_label(config.tor.enabled)
    );

    let _ = writeln!(out, "\n{}", ui::bold("Logging"));
    let _ = writeln!(
        out,
        "Log dir:        {}",
        display_path(&layout::log_dir(data_dir, config))
    );
    let _ = writeln!(
        out,
        "Logging:        {}",
        ui::enabled_label(config.logging.enabled)
    );
}
