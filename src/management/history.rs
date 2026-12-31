//! Short, local record for the operator. Never keep requests, credentials,
//! guest output, package bytes or whole responses in this history.

use std::{
    collections::VecDeque,
    sync::{Arc, Mutex},
};

use super::{ProgressSink, Request, Response, Result};
use crate::plugins::plugin::lock;

#[derive(Default)]
pub struct History(Mutex<VecDeque<String>>);

impl History {
    pub fn add(&self, text: &str) {
        let mut recent = lock(&self.0);
        let now = time::OffsetDateTime::now_utc();
        let message: String = text
            .chars()
            .filter(|c| !c.is_control())
            .take(1500)
            .collect();
        recent.push_front(format!(
            "{:02}:{:02}:{:02} UTC · {message}",
            now.hour(),
            now.minute(),
            now.second()
        ));
        recent.truncate(32);
    }

    pub(super) fn recent(&self) -> Vec<String> {
        lock(&self.0).iter().cloned().collect()
    }
}

pub(super) struct Attempt {
    action: &'static str,
    phases: Arc<Mutex<VecDeque<String>>>,
}

pub(super) fn track(request: &Request, progress: ProgressSink) -> (ProgressSink, Option<Attempt>) {
    let action = match request {
        Request::CheckAppUpdates => "Application check",
        Request::DownloadAppUpdate { sha256: _ } => "Application download",
        Request::PrepareApp(_) => "Application review",
        Request::ApproveApp {
            plan: _,
            without: _,
        } => "Application activation",
        Request::CheckUpdates { source: _ } => "Plugin check",
        Request::Prepare(_) => "Plugin review",
        Request::Commit(_) => "Plugin installation",
        Request::Restart(_) => "Plugin restart",
        _ => return (progress, None),
    };
    let attempt = Attempt {
        action,
        phases: Arc::default(),
    };
    let phases = Arc::clone(&attempt.phases);
    let report = move |phase: String, fraction| {
        {
            let mut list = lock(&phases);
            if list.back() != Some(&phase) {
                if list.len() == 10 {
                    list.pop_front();
                }
                list.push_back(phase.clone());
            }
        }
        progress(phase, fraction);
    };
    (Arc::new(report), Some(attempt))
}

impl Attempt {
    pub(super) fn finish(self, result: &Result<Response>) -> String {
        let outcome = match result {
            Err(error) => format!("Failed. {}", error.message),
            Ok(Response::Installed(items)) => items
                .iter()
                .map(|item| {
                    let outcome = item.error.as_ref().map_or_else(
                        || item.note.clone().unwrap_or_else(|| "installed".to_owned()),
                        |e| format!("failed. {}", e.message),
                    );
                    format!("{} {} {outcome}", item.id, item.version)
                })
                .collect::<Vec<_>>()
                .join(", "),
            Ok(Response::Checked(items)) => items
                .iter()
                .map(|item| {
                    format!(
                        "{} {}",
                        item.source,
                        item.error
                            .as_ref()
                            .map_or("checked", |e| e.message.as_str())
                    )
                })
                .collect::<Vec<_>>()
                .join(", "),
            Ok(Response::AppPlan(plan)) => format!("{} {} ready for review", plan.id, plan.version),
            Ok(Response::Plan(plan)) => format!(
                "Ready for review. {}",
                plan.items
                    .iter()
                    .map(|item| format!("{} {}", item.id, item.version))
                    .collect::<Vec<_>>()
                    .join(", ")
            ),
            Ok(_) => "Succeeded".to_owned(),
        };
        let phases = lock(&self.phases).make_contiguous().join(" → ");
        format!("{} · {outcome} · {phases}", self.action)
    }
}
