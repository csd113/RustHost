//! Local CPU and memory use of plugins the operator chose to watch.

use std::{
    collections::{BTreeMap, HashMap, HashSet, VecDeque},
    fmt::Write as _,
    sync::{Mutex, Weak},
    time::{Duration, Instant},
};

use rusthost_package::{id::PackageId, manifest::LimitKey, units::format_size};
use serde::{Deserialize, Serialize};
use sysinfo::{Pid, ProcessRefreshKind, ProcessesToUpdate, System};
use tokio::{sync::Notify, task::spawn_blocking, time::sleep};

use crate::plugins::{
    engine::{Engine, Entry},
    plugin::{Plugin, lock},
};

const INTERVAL: Duration = Duration::from_secs(2);
/// Five minutes.
const MAX_SAMPLES: usize = 150;

/// Use of a plugin's whole process tree. `None` means the system did not say.
#[derive(Debug, Clone, Copy, Default, PartialEq, Serialize, Deserialize)]
pub struct Sample {
    /// Percentage of one core, so 250 means two and a half cores.
    pub cpu: Option<f64>,
    /// Bytes.
    pub memory: Option<u64>,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Usage {
    pub enabled: bool,
    pub worker_threads: Option<u64>,
    pub max_concurrent_jobs: Option<u64>,
    pub current: Sample,
    pub peak: Sample,
    /// Time covered by the samples.
    pub seconds: u64,
}

#[derive(Default)]
pub struct Monitor {
    history: Mutex<BTreeMap<PackageId, VecDeque<(Instant, Sample)>>>,
    /// Wakes the sampler when a plugin is switched on.
    wanted: Notify,
}

impl Monitor {
    pub(in crate::plugins) fn watch(&self, id: PackageId) {
        lock(&self.history).entry(id).or_default();
        self.wanted.notify_one();
    }

    pub fn forget(&self, id: &PackageId) {
        lock(&self.history).remove(id);
    }

    fn add(&self, plugin: &Plugin, sample: Sample) {
        let mut history = lock(&self.history);
        // An in-flight reading must not recreate a history after opt-out,
        // or add the retiring process to its replacement's history.
        let Some(samples) = history.get_mut(&plugin.id) else {
            return;
        };
        if plugin.retiring.is_cancelled() {
            return;
        }
        if samples.len() >= MAX_SAMPLES {
            samples.pop_front();
        }
        samples.push_back((Instant::now(), sample));
        drop(history);
    }

    pub(in crate::plugins) fn usage(&self, entry: &Entry) -> Usage {
        let mut usage = Usage {
            enabled: entry.record.monitor,
            ..Usage::default()
        };
        let Ok(plugin) = &entry.plugin else {
            return usage;
        };
        if !entry.record.enabled || plugin.retiring.is_cancelled() {
            return usage;
        }
        usage.worker_threads = Some(plugin.worker_threads());
        usage.max_concurrent_jobs = Some(plugin.capacity().jobs);
        let mut history = lock(&self.history);
        let Some(samples) = history.get_mut(&entry.record.id).filter(|_| usage.enabled) else {
            return usage;
        };
        let now = Instant::now();
        samples.retain(|(at, _)| now.duration_since(*at) <= Duration::from_mins(5));
        if let (Some((first, _)), Some((last, sample))) = (samples.front(), samples.back()) {
            usage.seconds = last.duration_since(*first).as_secs();
            if now.duration_since(*last) <= INTERVAL * 3 {
                usage.current = *sample;
            }
        }
        usage.peak = Sample {
            cpu: samples
                .iter()
                .filter_map(|(_, sample)| sample.cpu)
                .max_by(f64::total_cmp),
            memory: samples.iter().filter_map(|(_, sample)| sample.memory).max(),
        };
        drop(history);
        usage
    }
}

/// Sample while at least one plugin is watched, until the engine is gone.
pub async fn run(engine: Weak<Engine>) {
    let mut system = match System::new() {
        Ok(system) => system,
        Err(error) => {
            log::warn!("Plugin resource use cannot be measured on this system: {error}");
            return;
        }
    };
    let mut known = HashSet::new();
    loop {
        let Some(current) = engine.upgrade() else {
            return;
        };
        let watched = current.enabled(|record, _| record.monitor);
        if watched.is_empty() {
            known.clear();
            let wanted = current.monitor.wanted.notified();
            tokio::select! {
                () = wanted => {}
                // Look again now and then, so a dropped engine ends this task.
                () = sleep(Duration::from_secs(30)) => {}
            }
            continue;
        }
        let measured = spawn_blocking(move || {
            let roots: Vec<_> = watched.iter().map(|plugin| plugin.pids()).collect();
            let mut children: HashMap<Pid, Vec<Pid>> = HashMap::new();
            let mut pids = HashSet::new();
            if roots.iter().any(|root| !root.is_empty()) {
                system.refresh_processes_specifics(
                    ProcessesToUpdate::All,
                    true,
                    ProcessRefreshKind::nothing()
                        .with_cpu()
                        .with_memory()
                        .without_tasks(),
                );
                // All watched plugins share one process snapshot and child index.
                for (pid, process) in system.processes() {
                    pids.insert(*pid);
                    if let Some(parent) = process.parent() {
                        children.entry(parent).or_default().push(*pid);
                    }
                }
            }
            let samples: Vec<_> = watched
                .into_iter()
                .zip(roots)
                .map(|(plugin, roots)| (plugin, measure(&system, &roots, &known, &children)))
                .collect();
            (system, pids, samples)
        });
        let Ok((returned, pids, samples)) = measured.await else {
            log::error!("Resource monitoring stopped after an internal failure");
            return;
        };
        (system, known) = (returned, pids);
        for (plugin, sample) in samples {
            current.monitor.add(&plugin, sample);
        }
        drop(current);
        sleep(INTERVAL).await;
    }
}

/// Add up the processes in `roots` and everything they started. CPU use needs
/// two looks at a process, so one that is not `known` yet has none.
fn measure(
    system: &System,
    roots: &[u32],
    known: &HashSet<Pid>,
    children: &HashMap<Pid, Vec<Pid>>,
) -> Sample {
    let mut waiting: Vec<Pid> = roots.iter().copied().map(Pid::from_u32).collect();
    let mut seen = HashSet::new();
    let (mut cpu, mut memory) = (None, None);
    while let Some(pid) = waiting.pop() {
        if !seen.insert(pid) {
            continue;
        }
        waiting.extend(children.get(&pid).into_iter().flatten());
        if let Some(process) = system.process(pid) {
            memory = Some(process.memory().saturating_add(memory.unwrap_or(0)));
            if known.contains(&pid) {
                cpu = Some(f64::from(process.cpu_usage()) + cpu.unwrap_or(0.0));
            }
        }
    }
    if roots.is_empty() {
        // Nothing runs, which is a measurement and not a gap.
        return Sample {
            cpu: Some(0.0),
            memory: Some(0),
        };
    }
    Sample { cpu, memory }
}

#[must_use]
pub fn show_cpu(cpu: Option<f64>) -> String {
    cpu.map_or_else(|| "unavailable".to_owned(), |cpu| format!("{cpu:.0}%"))
}

#[must_use]
pub fn show_memory(memory: Option<u64>) -> String {
    memory.map_or_else(|| "unavailable".to_owned(), format_size)
}

/// A report the operator may pass on. It names no address, path, account or
/// content, and nothing here sends it.
pub fn report(plugin: &Plugin, usage: &Usage) -> String {
    let manifest = &plugin.package.manifest;
    let (counts, values) = (plugin.counts(), plugin.values());
    let mut text = String::new();
    let _ = writeln!(text, "RustHost plugin resource report");
    let _ = writeln!(text, "Plugin: {} {}", manifest.id, manifest.version);
    let _ = writeln!(text, "RustHost: {}", crate::version::package_version());
    let _ = writeln!(
        text,
        "System: {} {}",
        std::env::consts::OS,
        std::env::consts::ARCH
    );
    let _ = writeln!(text, "Sampled: {} s", usage.seconds);
    let _ = writeln!(
        text,
        "CPU, 100% is one core: current {}, peak {}",
        show_cpu(usage.current.cpu),
        show_cpu(usage.peak.cpu)
    );
    let _ = writeln!(
        text,
        "Memory: current {}, peak {}",
        show_memory(usage.current.memory),
        show_memory(usage.peak.memory)
    );
    let _ = writeln!(text, "Limits:");
    for key in LimitKey::ALL {
        let limit = if key == LimitKey::WorkerThreads {
            plugin.worker_threads()
        } else {
            values.limit(key)
        };
        let value = key.unit().display(limit);
        let _ = writeln!(text, "  {}: {value}", key.name());
    }
    let _ = writeln!(
        text,
        "Calls since start: {} succeeded, {} failed, {} cancelled",
        counts.succeeded, counts.failed, counts.cancelled
    );
    for operation in &manifest.operations {
        let calls = counts
            .by_operation
            .get(operation.id.as_str())
            .copied()
            .unwrap_or(0);
        let _ = writeln!(text, "  {}: {calls}", operation.id);
    }
    text
}
