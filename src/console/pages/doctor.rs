use std::fmt::Write as _;

use crate::{
    console::{state::Selection, ui},
    diagnostics::report::{CheckStatus, DoctorReport},
};

#[derive(Default)]
pub struct DoctorPage {
    pub report: Option<DoctorReport>,
    selected: Selection,
    expanded: Option<usize>,
}

impl DoctorPage {
    fn section_count(&self) -> usize {
        self.report
            .as_ref()
            .map_or(0, |report| report.sections().len())
    }

    pub fn set_report(&mut self, report: DoctorReport) {
        self.report = Some(report);
        self.selected.clamp(self.section_count());
    }

    pub fn up(&mut self) {
        self.selected.up(self.section_count());
    }

    pub fn down(&mut self) {
        self.selected.down(self.section_count());
    }

    pub fn toggle_section(&mut self) {
        let selected = self.selected.index();
        self.expanded = (self.expanded != Some(selected)).then_some(selected);
    }
}

pub fn render(page: &DoctorPage) -> String {
    let mut out = String::with_capacity(2_048);
    ui::push_header(&mut out, "Doctor");
    out.push_str("\r\n");
    if let Some(report) = &page.report {
        for (index, section) in report.sections().iter().enumerate() {
            let marker = if index == page.selected.index() {
                ui::bold(">")
            } else {
                " ".to_owned()
            };
            let status = ui::check_status(section.status());
            let _ = writeln!(out, "{marker} {:<12} {status}\r", section.name());
            if page.expanded == Some(index) {
                for check in section.checks() {
                    let status = ui::check_status(check.status);
                    let _ = writeln!(out, "    {status} {}\r", check.message);
                }
            }
        }
        out.push_str("\r\n");
        let result = if report.has_failures() {
            CheckStatus::Fail
        } else {
            CheckStatus::Pass
        };
        let _ = writeln!(
            out,
            "Result: {} {}\r",
            ui::check_status(result),
            report.conclusion()
        );
    } else {
        out.push_str("Running checks…\r\n");
    }
    out.push_str("\r\n");
    ui::push_controls_footer(
        &mut out,
        "[R] Re-run fast checks  [D] Run deep checks  [Enter] Expand/collapse\r\n\
         [↑↓/jk] Navigate sections  [Esc] Back",
    );
    out
}
