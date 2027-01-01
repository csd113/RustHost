use std::fmt::Write as _;

use crate::{
    console::{ui, viewport::Viewport},
    host::runtime::metrics::format_bytes,
    management::diagnostics::site::{FileState, SiteReport},
    platform::{os::local_time, storage::display::display_path},
};

#[derive(Default)]
pub struct SitePage {
    pub report: Option<SiteReport>,
    pub viewport: Viewport,
}

impl SitePage {
    pub fn set_report(&mut self, report: SiteReport) {
        self.report = Some(report);
        self.viewport = Viewport::default();
    }
}

pub fn render(page: &mut SitePage, size: (u16, u16)) -> String {
    let mut body = String::with_capacity(1_536);
    ui::push_header(&mut body, "RustHost Menu / Site");
    body.push('\n');
    match &page.report {
        Some(report) => render_report(&mut body, report),
        None => body.push_str("Inspecting the site…\n"),
    }
    body.push('\n');
    page.viewport.compose(
        &body,
        &format!("{}\n[R] Refresh  [↑↓/jk] Scroll  [Esc] Back", ui::RULE),
        size,
    )
}

fn render_report(out: &mut String, report: &SiteReport) {
    let _ = writeln!(out, "{}\n", ui::bold("Active site (being served)"));
    if let Some(active) = &report.active {
        let _ = writeln!(out, "Root:  {}", display_path(&active.root));
        let _ = writeln!(
            out,
            "Files: {} ({})",
            active.file_count,
            format_bytes(active.total_bytes)
        );
    } else {
        let _ = writeln!(out, "No site has been published yet.");
    }

    let _ = writeln!(
        out,
        "\n{}\n",
        ui::bold("Files on disk (candidate for the next reload)")
    );
    let _ = writeln!(out, "Root: {}", display_path(&report.candidate_root));
    let _ = writeln!(out, "Checked at {}", report.checked_at);
    for warning in &report.warnings {
        let _ = writeln!(out, "{}", ui::yellow(warning));
    }

    let _ = writeln!(out, "\n{}\n", ui::bold("Primary files"));
    for file in &report.primary_files {
        let _ = writeln!(
            out,
            "{:<14} {:<16} {}",
            file.purpose,
            file.name,
            file_state_label(&file.state)
        );
    }

    let summary = &report.summary;
    let _ = writeln!(out, "\n{}\n", ui::bold("Static summary"));
    let _ = writeln!(out, "HTML files:        {}", summary.html);
    let _ = writeln!(out, "CSS files:         {}", summary.css);
    let _ = writeln!(out, "JS files:          {}", summary.js);
    let _ = writeln!(out, "Images:            {}", summary.images);
    let _ = writeln!(out, "Other files:       {}", summary.other);
}

fn file_state_label(state: &FileState) -> String {
    match state {
        FileState::Present { size, modified } => {
            let modified = modified
                .and_then(local_time::file_date)
                .map_or_else(|| "modified unknown".to_owned(), modified_label);
            format!("{:<10} {modified}", format_bytes(*size))
        }
        FileState::Missing => ui::dim("missing"),
        FileState::Unusable(reason) => ui::yellow(reason),
    }
}

fn modified_label(modified: time::Date) -> String {
    let today = local_time::now().date();
    if modified == today {
        "modified today".to_owned()
    } else if modified.next_day() == Some(today) {
        "modified yesterday".to_owned()
    } else {
        format!("modified {modified}")
    }
}
