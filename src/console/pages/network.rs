use std::fmt::Write as _;

use crate::{
    console::ui,
    management::diagnostics::{
        network::{ListenerRow, NetworkReport},
        report::CheckStatus,
    },
};

pub fn render(report: Option<&NetworkReport>) -> String {
    let mut out = String::with_capacity(1_024);
    ui::push_header(&mut out, "RustHost Menu / Network");
    out.push_str("\r\n");
    if let Some(report) = report {
        let _ = writeln!(out, "{}\r", ui::bold("Listeners"));
        out.push_str("\r\n");
        out.push_str("Listener       Address                State\r\n");
        for row in &report.listeners {
            render_row(&mut out, row);
        }
        out.push_str("\r\n");
        let _ = writeln!(out, "{}\r", ui::bold("Checks"));
        out.push_str("\r\n");
        for check in report.checks.checks() {
            let _ = writeln!(
                out,
                "{} {}\r",
                ui::check_status(check.status),
                check.message
            );
        }
    } else {
        out.push_str("Checking listeners…\r\n");
    }
    out.push_str("\r\n");
    ui::push_controls_footer(&mut out, "[R] Refresh  [Esc] Back");
    out
}

fn render_row(out: &mut String, row: &ListenerRow) {
    let state = match row.status {
        CheckStatus::Pass => ui::green(row.state),
        CheckStatus::Warn => ui::yellow(row.state),
        CheckStatus::Fail => ui::red(row.state),
        CheckStatus::NotRun => ui::dim(row.state),
    };
    let _ = writeln!(out, "{:<14} {:<22} {state}\r", row.label, row.address);
}
