//! Check results and the Doctor report built from them.

use std::{
    fmt::Write as _,
    io,
    path::{Path, PathBuf},
};

use time::format_description::well_known::Rfc3339;

use crate::{
    platform::local_time,
    storage::{display::display_path, files::Directory},
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CheckStatus {
    Pass,
    Warn,
    Fail,
    NotRun,
}

impl CheckStatus {
    pub const fn label(self) -> &'static str {
        match self {
            Self::Pass => "PASS",
            Self::Warn => "WARN",
            Self::Fail => "FAIL",
            Self::NotRun => "NOT RUN",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Check {
    pub status: CheckStatus,
    pub message: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Section {
    name: &'static str,
    checks: Vec<Check>,
}

impl Section {
    pub const fn new(name: &'static str) -> Self {
        Self {
            name,
            checks: Vec::new(),
        }
    }

    pub fn push(&mut self, status: CheckStatus, message: impl Into<String>) {
        self.checks.push(Check {
            status,
            message: message.into(),
        });
    }

    pub fn pass(&mut self, message: impl Into<String>) {
        self.push(CheckStatus::Pass, message);
    }

    pub fn warn(&mut self, message: impl Into<String>) {
        self.push(CheckStatus::Warn, message);
    }

    pub fn fail(&mut self, message: impl Into<String>) {
        self.push(CheckStatus::Fail, message);
    }

    pub fn not_run(&mut self, message: impl Into<String>) {
        self.push(CheckStatus::NotRun, message);
    }

    pub const fn name(&self) -> &'static str {
        self.name
    }

    pub fn checks(&self) -> &[Check] {
        &self.checks
    }

    /// The most serious result in the section.
    pub fn status(&self) -> CheckStatus {
        [CheckStatus::Fail, CheckStatus::Warn, CheckStatus::Pass]
            .into_iter()
            .find(|status| self.checks.iter().any(|check| check.status == *status))
            .unwrap_or(CheckStatus::NotRun)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DoctorReport {
    data_dir: PathBuf,
    settings_path: Option<PathBuf>,
    generated_at: Option<String>,
    sections: Vec<Section>,
}

impl DoctorReport {
    pub fn new(data_dir: &Path, settings_path: Option<&Path>, sections: Vec<Section>) -> Self {
        Self {
            data_dir: data_dir.to_path_buf(),
            settings_path: settings_path.map(Path::to_path_buf),
            generated_at: local_time::now().format(&Rfc3339).ok(),
            sections,
        }
    }

    #[must_use]
    pub fn sections(&self) -> &[Section] {
        &self.sections
    }

    #[must_use]
    pub fn has_failures(&self) -> bool {
        self.sections
            .iter()
            .any(|section| section.status() == CheckStatus::Fail)
    }

    #[must_use]
    pub fn conclusion(&self) -> &'static str {
        if self.has_failures() {
            "RustHost is not ready to start."
        } else {
            "RustHost appears ready to start."
        }
    }

    #[must_use]
    pub fn render_text(&self) -> String {
        let mut out = String::with_capacity(2_048);
        let _ = writeln!(out, "RustHost Doctor\n");
        let _ = writeln!(out, "Data directory: {}", display_path(&self.data_dir));
        if let Some(settings_path) = &self.settings_path {
            let _ = writeln!(out, "Settings: {}", display_path(settings_path));
        }
        if let Some(generated_at) = &self.generated_at {
            let _ = writeln!(out, "Generated: {generated_at}");
        }
        for section in &self.sections {
            let _ = writeln!(out, "\n{}", section.name);
            for check in &section.checks {
                let _ = writeln!(out, "{} {}", check.status.label(), check.message);
            }
        }
        let result = if self.has_failures() {
            CheckStatus::Fail
        } else {
            CheckStatus::Pass
        };
        let _ = writeln!(out, "\nResult\n{} {}", result.label(), self.conclusion());
        out
    }

    /// Save the report, the only file Doctor writes, and record the outcome in
    /// the section called `section`. `required` makes a failed write a failure.
    pub fn save(&mut self, path: &Path, required: bool, section: &str) {
        self.record_save(
            section,
            CheckStatus::Pass,
            format!("doctor.log is intentionally written at {}", path.display()),
        );
        if let Err(error) = write_report(path, &self.render_text()) {
            let status = if required {
                CheckStatus::Fail
            } else {
                CheckStatus::Warn
            };
            self.record_save(
                section,
                status,
                format!("doctor.log could not be written: {error}"),
            );
        }
    }

    fn record_save(&mut self, name: &str, status: CheckStatus, message: String) {
        if let Some(section) = self
            .sections
            .iter_mut()
            .find(|section| section.name == name)
        {
            section
                .checks
                .retain(|check| !check.message.starts_with("doctor.log"));
            section.push(status, message);
        }
    }
}

fn write_report(path: &Path, text: &str) -> io::Result<()> {
    let parent = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let name = path
        .file_name()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "invalid report path"))?;
    Directory::open(parent)?.write(name, text.as_bytes(), true)?;
    Ok(())
}
