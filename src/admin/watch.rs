//! What the page shows of the running instance.
//!
//! Each reading is taken by a task of its own and kept with its age. Every
//! viewer gets the same copy, so another open page causes no work, and a
//! reading that hangs delays nothing but itself. Nothing is read while nobody
//! is signed in.

use std::{
    collections::{BTreeMap, VecDeque},
    fs,
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

use serde::Serialize;
use serde_json::{Value, json};
use sysinfo::{Pid, ProcessRefreshKind, ProcessesToUpdate, System};
use tokio::{sync::watch, task::JoinSet, time::sleep};
use tokio_util::sync::CancellationToken;

use super::{access::Access, actions::describe};
use crate::{
    management::{Management, Request},
    plugins::{install::blocking, plugin::lock},
    storage::{free_space, layout},
};

pub const SAMPLE_INTERVAL: Duration = Duration::from_secs(2);
/// Five minutes.
const MAX_SAMPLES: usize = 150;
const VIEW_INTERVAL: Duration = Duration::from_secs(2);
/// It opens the packages in the plugins folder.
const PLUGINS_INTERVAL: Duration = Duration::from_secs(10);
const STORAGE_INTERVAL: Duration = Duration::from_secs(60);
const IDLE_CHECK: Duration = Duration::from_secs(2);
/// A folder with more entries is reported as "at least".
const MAX_COUNTED: usize = 100_000;

struct Sample {
    at: Instant,
    /// Percentage of one core.
    cpu: Option<f64>,
    memory: Option<u64>,
}

struct Reading {
    at: Instant,
    /// The last good answer stays while newer ones fail.
    value: Option<Value>,
    problem: Option<String>,
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum Topic {
    Plugins,
    App,
    Tor,
    Jobs,
    Storage,
}

impl Topic {
    pub const ALL: [Self; 5] = [
        Self::Plugins,
        Self::App,
        Self::Tor,
        Self::Jobs,
        Self::Storage,
    ];

    pub const fn name(self) -> &'static str {
        match self {
            Self::Plugins => "plugins",
            Self::App => "app",
            Self::Tor => "tor",
            Self::Jobs => "jobs",
            Self::Storage => "storage",
        }
    }
}

pub struct Watch {
    samples: Mutex<VecDeque<Sample>>,
    readings: Mutex<BTreeMap<Topic, Reading>>,
    /// Counts reasons to look again at once.
    wanted: watch::Sender<u64>,
}

impl Watch {
    pub fn new() -> Self {
        Self {
            samples: Mutex::default(),
            readings: Mutex::default(),
            wanted: watch::Sender::new(0),
        }
    }

    /// Something changed or somebody came: read everything again soon.
    pub fn refresh(&self) {
        self.wanted
            .send_modify(|count| *count = count.wrapping_add(1));
    }

    /// Age in seconds, CPU and memory, oldest first.
    pub fn samples(&self) -> Value {
        let samples: Vec<Value> = lock(&self.samples)
            .iter()
            .map(|sample| {
                let age = sample.at.elapsed().as_secs_f64();
                json!([(age * 10.0).round() / 10.0, sample.cpu, sample.memory])
            })
            .collect();
        json!({ "interval": SAMPLE_INTERVAL.as_secs(), "samples": samples })
    }

    /// The last answer with its age, or `null` before the first one.
    pub fn reading(&self, topic: Topic) -> Value {
        lock(&self.readings)
            .get(&topic)
            .map_or(Value::Null, |reading| {
                json!({
                    "age": reading.at.elapsed().as_secs(),
                    "value": reading.value,
                    "problem": reading.problem,
                })
            })
    }

    pub fn value(&self, topic: Topic) -> Option<Value> {
        lock(&self.readings).get(&topic)?.value.clone()
    }

    fn keep(&self, topic: Topic, outcome: Result<Value, String>) {
        let mut readings = lock(&self.readings);
        let old = readings.remove(&topic);
        let reading = match outcome {
            Ok(value) => Reading {
                at: Instant::now(),
                value: Some(value),
                problem: None,
            },
            Err(problem) => Reading {
                at: old.as_ref().map_or_else(Instant::now, |old| old.at),
                value: old.and_then(|old| old.value),
                problem: Some(problem),
            },
        };
        readings.insert(topic, reading);
    }

    /// Start one task for each reading. They end with `tasks`.
    pub fn start(
        self: &Arc<Self>,
        access: &Arc<Access>,
        management: &Management,
        data_dir: &Path,
        tasks: &mut JoinSet<()>,
    ) {
        tasks.spawn(Arc::clone(self).sample(Arc::clone(access)));
        for (topic, request, interval) in [
            (Topic::Plugins, Request::Plugins, PLUGINS_INTERVAL),
            (Topic::App, Request::App, VIEW_INTERVAL),
            (Topic::Tor, Request::Tor, VIEW_INTERVAL),
            (Topic::Jobs, Request::Jobs, VIEW_INTERVAL),
        ] {
            let management = management.clone();
            let ask = move || {
                let (management, request) = (management.clone(), request.clone());
                async move {
                    let quiet = Arc::new(|_, _| {});
                    management
                        .handle(request, quiet, CancellationToken::new())
                        .await
                        .and_then(describe)
                        .map_err(|error| error.message)
                }
            };
            tasks.spawn(Arc::clone(self).follow(topic, interval, Arc::clone(access), ask));
        }
        let (watch, data_dir) = (Arc::clone(self), data_dir.to_owned());
        let measure = move || {
            let app = watch
                .value(Topic::App)
                .and_then(|view| view.pointer("/app/id")?.as_str().map(str::to_owned));
            let data_dir = data_dir.clone();
            async move {
                blocking(move || Ok(storage(&data_dir, app.as_deref())))
                    .await
                    .map_err(|error| error.message)
            }
        };
        tasks.spawn(Arc::clone(self).follow(
            Topic::Storage,
            STORAGE_INTERVAL,
            Arc::clone(access),
            measure,
        ));
    }

    async fn follow<F>(
        self: Arc<Self>,
        topic: Topic,
        interval: Duration,
        access: Arc<Access>,
        read: impl Fn() -> F + Send,
    ) where
        F: Future<Output = Result<Value, String>> + Send,
    {
        let mut wanted = self.wanted.subscribe();
        loop {
            wanted.mark_unchanged();
            let pause = if access.is_in_use() {
                let outcome = read().await;
                self.keep(topic, outcome);
                interval
            } else {
                IDLE_CHECK
            };
            tokio::select! {
                () = sleep(pause) => {}
                changed = wanted.changed() => {
                    if changed.is_err() {
                        return;
                    }
                }
            }
        }
    }

    /// CPU and memory of this process. Plugins are processes of their own.
    async fn sample(self: Arc<Self>, access: Arc<Access>) {
        let mut system = match System::new() {
            Ok(system) => system,
            Err(error) => {
                log::warn!("Resource use cannot be measured on this system: {error}");
                return;
            }
        };
        let pid = Pid::from_u32(std::process::id());
        // CPU use needs two looks, not too far apart.
        let mut is_known = false;
        loop {
            if !access.is_in_use() {
                is_known = false;
                sleep(IDLE_CHECK).await;
                continue;
            }
            let measured = tokio::task::spawn_blocking(move || {
                let kind = ProcessRefreshKind::nothing()
                    .with_cpu()
                    .with_memory()
                    .without_tasks();
                system.refresh_processes_specifics(ProcessesToUpdate::Some(&[pid]), true, kind);
                system
            });
            let Ok(returned) = measured.await else {
                log::warn!("Resource sampling stopped after an internal failure");
                return;
            };
            system = returned;
            let process = system.process(pid);
            let sample = Sample {
                at: Instant::now(),
                cpu: process
                    .filter(|_| is_known)
                    .map(|process| f64::from(process.cpu_usage())),
                memory: process.map(sysinfo::Process::memory),
            };
            is_known = process.is_some();
            {
                let mut samples = lock(&self.samples);
                if samples.len() >= MAX_SAMPLES {
                    samples.pop_front();
                }
                samples.push_back(sample);
            }
            sleep(SAMPLE_INTERVAL).await;
        }
    }
}

/// Bytes of the files below `folder`, and whether all of them were counted.
fn size_of(folder: &Path) -> Option<(u64, bool)> {
    let mut waiting: Vec<PathBuf> = vec![folder.to_owned()];
    let (mut bytes, mut counted) = (0_u64, 0_usize);
    while let Some(folder) = waiting.pop() {
        let entries = match fs::read_dir(&folder) {
            Ok(entries) => entries,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
            Err(_unreadable) => return None,
        };
        for entry in entries.flatten() {
            counted = counted.saturating_add(1);
            if counted > MAX_COUNTED {
                return Some((bytes, false));
            }
            // Links are not followed.
            match entry.metadata() {
                Ok(metadata) if metadata.is_dir() => waiting.push(entry.path()),
                Ok(metadata) => bytes = bytes.saturating_add(metadata.len()),
                Err(_gone) => {}
            }
        }
    }
    Some((bytes, true))
}

/// Blocking.
fn storage(data_dir: &Path, app: Option<&str>) -> Value {
    let disk = free_space::space(data_dir);
    let size = |folder: PathBuf| {
        size_of(&folder).map(|(bytes, is_complete)| json!({ "bytes": bytes, "all": is_complete }))
    };
    let app = app.map(|id| {
        let folder = layout::app_data(data_dir, id);
        let database: u64 = ["database.sqlite", "database.sqlite-wal"]
            .iter()
            .filter_map(|name| folder.join(name).metadata().ok())
            .map(|metadata| metadata.len())
            .sum();
        json!({ "database": database, "files": size(folder.join("files")) })
    });
    json!({
        "available": disk.map(|disk| disk.available),
        "total": disk.map(|disk| disk.total),
        "app": app,
        "plugins": size(layout::plugins(data_dir)),
    })
}
