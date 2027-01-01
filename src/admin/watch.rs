//! What the page shows of the running instance.
//!
//! Each reading is taken by a task of its own and kept with its age. Every
//! viewer gets the same copy, so another open page causes no work, and a
//! reading that hangs delays nothing but itself. Nothing is read while nobody
//! is signed in. A change makes only those readings late that it concerns, and
//! what is slow to read is never read more often than its interval.

use std::{
    collections::{BTreeMap, VecDeque},
    fs,
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};

use serde::Serialize;
use serde_json::{Value, json};
use sysinfo::{Pid, ProcessRefreshKind, ProcessesToUpdate, System};
use tokio::{
    sync::Notify,
    task::JoinSet,
    time::{Instant as Clock, sleep, timeout},
};
use tokio_util::sync::CancellationToken;

use super::{access::Access, actions::describe};
use crate::{
    management::{Management, Request},
    platform::storage::{files, free_space, layout},
    plugins::{installation::install::blocking, integrations::tor, plugin::lock},
};

pub const SAMPLE_INTERVAL: Duration = Duration::from_secs(2);
/// Five minutes.
const MAX_SAMPLES: usize = 150;
const VIEW_INTERVAL: Duration = Duration::from_secs(2);
/// It opens the packages in the plugins folder.
const PLUGINS_INTERVAL: Duration = Duration::from_secs(10);
const STORAGE_INTERVAL: Duration = Duration::from_secs(60);
const IDLE_CHECK: Duration = Duration::from_secs(2);
/// How long the first look at the folders waits to hear which application runs.
const MAX_ORDER_WAIT: Duration = Duration::from_secs(10);
const ORDER_CHECK: Duration = Duration::from_millis(100);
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
    /// Identify repeated deliveries of the same snapshot, even as its age changes.
    sequence: u64,
    /// The last good answer stays while newer ones fail.
    value: Option<Value>,
    problem: Option<String>,
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum Topic {
    Plugins,
    Catalogue,
    App,
    Tor,
    Jobs,
    Storage,
}

impl Topic {
    pub const ALL: [Self; 6] = [
        Self::Plugins,
        Self::Catalogue,
        Self::App,
        Self::Tor,
        Self::Jobs,
        Self::Storage,
    ];

    pub const fn name(self) -> &'static str {
        match self {
            Self::Plugins => "plugins",
            Self::Catalogue => "catalogue",
            Self::App => "app",
            Self::Tor => "tor",
            Self::Jobs => "jobs",
            Self::Storage => "storage",
        }
    }
}

/// Several calls before the next look count as one.
#[derive(Default)]
struct Bell {
    notify: Notify,
    /// The reading is out of date, however young it is.
    is_late: AtomicBool,
}

pub struct Watch {
    samples: Mutex<VecDeque<Sample>>,
    sampler_failed: AtomicBool,
    readings: Mutex<BTreeMap<Topic, Reading>>,
    bells: BTreeMap<Topic, Bell>,
}

impl Watch {
    pub fn new() -> Self {
        Self {
            samples: Mutex::default(),
            sampler_failed: AtomicBool::new(false),
            readings: Mutex::default(),
            bells: Topic::ALL
                .into_iter()
                .map(|topic| (topic, Bell::default()))
                .collect(),
        }
    }

    /// Somebody came: read soon what is older than its interval.
    pub fn wake(&self) {
        // A sign-in or a resumed page needs a current key even after a
        // short gap. A second tab will ignore an unchanged key.
        let mut readings = lock(&self.readings);
        readings.remove(&Topic::Catalogue);
        self.refresh(&[Topic::Catalogue]);
        drop(readings);
        for bell in self.bells.values() {
            bell.notify.notify_one();
        }
    }

    /// Something changed: read these again soon.
    pub fn refresh(&self, topics: &[Topic]) {
        for bell in topics.iter().filter_map(|topic| self.bells.get(topic)) {
            bell.is_late.store(true, Ordering::Release);
            bell.notify.notify_one();
        }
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
        json!({
            "interval": SAMPLE_INTERVAL.as_secs(),
            "samples": samples,
            "failed": self.sampler_failed.load(Ordering::Relaxed),
        })
    }

    /// The last answer with its age, or `null` before the first one.
    pub fn reading(&self, topic: Topic) -> Value {
        lock(&self.readings)
            .get(&topic)
            .map_or(Value::Null, |reading| {
                json!({
                    "age": reading.at.elapsed().as_secs(),
                    "sequence": reading.sequence,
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
        // A new session or catalogue change requested another sample
        // while this one was reading the old files.
        if topic == Topic::Catalogue
            && self
                .bells
                .get(&topic)
                .is_some_and(|bell| bell.is_late.load(Ordering::Acquire))
        {
            return;
        }
        let old = readings.remove(&topic);
        let sequence = old.as_ref().map_or(0, |reading| reading.sequence);
        let reading = match outcome {
            Ok(value) => Reading {
                at: Instant::now(),
                sequence: sequence.wrapping_add(1),
                value: Some(value),
                problem: None,
            },
            Err(problem) => Reading {
                sequence,
                at: old.as_ref().map_or_else(Instant::now, |old| old.at),
                value: old.and_then(|old| old.value),
                problem: Some(problem),
            },
        };
        readings.insert(topic, reading);
    }

    /// Wait until `topic` was read once, but not for ever.
    async fn first(&self, topic: Topic) {
        let read = async {
            while !lock(&self.readings).contains_key(&topic) {
                sleep(ORDER_CHECK).await;
            }
        };
        if timeout(MAX_ORDER_WAIT, read).await.is_err() {
            log::debug!("The folders are measured without the application");
        }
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
                    if topic == Topic::Plugins {
                        management.plugin_state().await
                    } else {
                        let quiet = Arc::new(|_, _| {});
                        management
                            .handle(request, quiet, CancellationToken::new())
                            .await
                    }
                    .and_then(describe)
                    .map_err(|error| error.message)
                }
            };
            tasks.spawn(Arc::clone(self).follow(topic, interval, in_use(access), ask));
        }
        let management = management.clone();
        let catalogue = move || {
            let management = management.clone();
            async move {
                management
                    .catalogue_state()
                    .await
                    .map(|state| json!(state))
                    .map_err(|error| error.message)
            }
        };
        tasks.spawn(Arc::clone(self).follow(
            Topic::Catalogue,
            PLUGINS_INTERVAL,
            in_use(access),
            catalogue,
        ));
        let (watch, data_dir) = (Arc::clone(self), data_dir.to_owned());
        let measure = move || {
            let (watch, data_dir) = (Arc::clone(&watch), data_dir.clone());
            async move {
                watch.first(Topic::App).await;
                let app = watch
                    .value(Topic::App)
                    .and_then(|view| view.pointer("/app/id")?.as_str().map(str::to_owned));
                blocking(move || Ok(storage(&data_dir, app.as_deref())))
                    .await
                    .map_err(|error| error.message)
            }
        };
        tasks.spawn(Arc::clone(self).follow(
            Topic::Storage,
            STORAGE_INTERVAL,
            in_use(access),
            measure,
        ));
    }

    async fn follow<F>(
        self: Arc<Self>,
        topic: Topic,
        interval: Duration,
        is_in_use: impl Fn() -> bool + Send,
        read: impl Fn() -> F + Send,
    ) where
        F: Future<Output = Result<Value, String>> + Send,
    {
        let Some(bell) = self.bells.get(&topic) else {
            return;
        };
        let mut last: Option<Clock> = None;
        loop {
            let age = last.map(|last| last.elapsed());
            let wait = age.map_or(Duration::ZERO, |age| interval.saturating_sub(age));
            let pause = if !is_in_use() {
                IDLE_CHECK
            } else if bell.is_late.swap(false, Ordering::AcqRel) || wait.is_zero() {
                let outcome = read().await;
                self.keep(topic, outcome);
                last = Some(Clock::now());
                interval
            } else {
                wait
            };
            tokio::select! {
                () = sleep(pause) => {}
                () = bell.notify.notified() => {}
            }
        }
    }

    /// CPU and memory of this process. Plugins are processes of their own.
    async fn sample(self: Arc<Self>, access: Arc<Access>) {
        let mut system = match System::new() {
            Ok(system) => system,
            Err(error) => {
                self.sampler_failed.store(true, Ordering::Relaxed);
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
                self.sampler_failed.store(true, Ordering::Relaxed);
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

fn in_use(access: &Arc<Access>) -> impl Fn() -> bool + Send + use<> {
    let access = Arc::clone(access);
    move || access.is_in_use()
}

#[derive(Clone, Copy, Serialize)]
struct Size {
    bytes: u64,
    all: bool,
}

/// Count a subtree in the same walk, with the same limit, as its parent.
fn sizes(folder: PathBuf, part: Option<&Path>) -> Option<(Size, Size)> {
    let mut waiting = vec![folder];
    let (mut total, mut subtotal, mut counted) = (0_u64, 0_u64, 0_usize);
    let measured = |bytes, all| Size { bytes, all };
    while let Some(folder) = waiting.pop() {
        if !files::check_dir(&folder).ok()? {
            continue;
        }
        let included = part.is_some_and(|path| folder.starts_with(path));
        for entry in fs::read_dir(folder).ok()? {
            if counted == MAX_COUNTED {
                return Some((measured(total, false), measured(subtotal, false)));
            }
            counted += 1;
            let entry = entry.ok()?;
            let metadata = entry.metadata().ok()?;
            if files::is_link(&metadata) {
                continue;
            }
            if metadata.is_dir() {
                waiting.push(entry.path());
            } else if metadata.is_file() {
                total = total.saturating_add(metadata.len());
                if included {
                    subtotal = subtotal.saturating_add(metadata.len());
                }
            }
        }
    }
    Some((measured(total, true), measured(subtotal, true)))
}

/// A missing database or journal counts as zero. An unreadable or redirected
/// file makes the figure unknown, even if the other file is available.
fn database_size(folder: &Path) -> Option<u64> {
    ["database.sqlite", "database.sqlite-wal"]
        .into_iter()
        .try_fold(0_u64, |bytes, name| {
            match folder.join(name).symlink_metadata() {
                Ok(file) if file.is_file() && !files::is_link(&file) => {
                    bytes.checked_add(file.len())
                }
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => Some(bytes),
                _ => None,
            }
        })
}

/// Blocking.
fn storage(data_dir: &Path, app: Option<&str>) -> Value {
    let disk = free_space::space(data_dir);
    let cache = tor::cache_dir(data_dir);
    let plugins = sizes(layout::plugins(data_dir), Some(&cache));
    let arti_cache = plugins
        .filter(|_| files::check_dirs(&cache, 4).is_ok())
        .map(|(_, cache)| cache);
    let app = app.map(|id| {
        let folder = layout::app_data(data_dir, id);
        let checked = files::check_dirs(&folder, 2).ok();
        let database = checked.and_then(|()| database_size(&folder));
        let files = checked
            .and_then(|()| sizes(folder.join("files"), None))
            .map(|(total, _)| total);
        json!({ "database": database, "files": files })
    });
    json!({
        "available": disk.map(|disk| disk.available),
        "total": disk.map(|disk| disk.total),
        "app": app,
        "plugins": plugins.map(|(total, _)| total),
        "arti_cache": arti_cache,
    })
}

#[cfg(test)]
#[path = "../tests/unit/admin/watch.rs"]
mod tests;
