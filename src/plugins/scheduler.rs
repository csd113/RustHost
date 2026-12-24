//! Which call may run now.
//!
//! A first call takes an instance slot and a slot of its plugin together, so
//! it never holds one while waiting for the other. A call between plugins
//! waits only for a slot of the called plugin and goes ahead of first calls.
//! Plugins cannot depend on each other in a cycle, so no wait can.

use std::{
    collections::{BTreeMap, VecDeque},
    sync::{Arc, Mutex, MutexGuard, PoisonError},
};

use rusthost_package::id::PackageId;
use tokio::sync::oneshot;

use super::failure::{CallError, Result, code};
use crate::config::PluginsConfig;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Slot {
    Job,
    Request,
}

/// How many calls one plugin may run at the same time.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Capacity {
    pub jobs: u64,
    pub requests: u64,
}

type Waiter = oneshot::Sender<Permit>;

#[derive(Default)]
struct Lane {
    active_jobs: u64,
    active_requests: u64,
    capacity: Option<Capacity>,
    nested_jobs: VecDeque<Waiter>,
    nested_requests: VecDeque<Waiter>,
    root_jobs: VecDeque<Waiter>,
}

impl Lane {
    fn is_free(&self, slot: Slot) -> bool {
        self.capacity.is_some_and(|capacity| match slot {
            Slot::Job => self.active_jobs < capacity.jobs,
            Slot::Request => self.active_requests < capacity.requests,
        })
    }

    const fn active(&mut self, slot: Slot) -> &mut u64 {
        match slot {
            Slot::Job => &mut self.active_jobs,
            Slot::Request => &mut self.active_requests,
        }
    }

    const fn nested(&mut self, slot: Slot) -> &mut VecDeque<Waiter> {
        match slot {
            Slot::Job => &mut self.nested_jobs,
            Slot::Request => &mut self.nested_requests,
        }
    }
}

struct State {
    lanes: BTreeMap<PackageId, Lane>,
    /// First jobs running in the whole instance.
    active_jobs: u64,
    /// The plugin that last started a first job; the next one has priority.
    last_served: Option<PackageId>,
}

pub struct Scheduler {
    max_active_jobs: u64,
    /// First jobs that may wait at once, for all plugins together.
    max_queued_jobs: u32,
    state: Mutex<State>,
}

struct Taken {
    plugin: PackageId,
    slot: Slot,
    /// Also holds an instance job slot.
    counted: bool,
}

/// A running call's slots, given back when dropped.
pub struct Permit {
    scheduler: Arc<Scheduler>,
    taken: Taken,
}

impl Drop for Permit {
    fn drop(&mut self) {
        self.scheduler.lock().give_back(&self.taken);
        self.scheduler.dispatch();
    }
}

/// Waits for a permit. Dropping it gives up the place in the queue.
pub struct Waiting(oneshot::Receiver<Permit>);

impl Waiting {
    pub async fn permit(self) -> Result<Permit> {
        self.0.await.map_err(|_removed| {
            CallError::retryable(code::UNAVAILABLE, "the plugin was stopped or replaced")
        })
    }
}

impl Scheduler {
    pub fn new(limits: &PluginsConfig) -> Arc<Self> {
        Arc::new(Self {
            max_active_jobs: u64::from(limits.active_jobs),
            max_queued_jobs: limits.queued_jobs,
            state: Mutex::new(State {
                lanes: BTreeMap::new(),
                active_jobs: 0,
                last_served: None,
            }),
        })
    }

    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Accept calls for a plugin, or change its limits.
    pub fn open(self: &Arc<Self>, plugin: &PackageId, capacity: Capacity) {
        self.lock()
            .lanes
            .entry(plugin.clone())
            .or_default()
            .capacity = Some(capacity);
        self.dispatch();
    }

    /// Stop starting calls for a plugin and fail the ones that wait.
    pub fn close(&self, plugin: &PackageId) {
        if let Some(lane) = self.lock().lanes.get_mut(plugin) {
            lane.capacity = None;
            // A waiter learns of it when its sender is dropped.
            lane.nested_jobs.clear();
            lane.nested_requests.clear();
            lane.root_jobs.clear();
        }
    }

    /// Start a first job, or queue it if no slot is free.
    ///
    /// # Errors
    /// Fails at once if it would have to wait and too many do already.
    pub fn root_job(self: &Arc<Self>, plugin: &PackageId) -> Result<Waiting> {
        let (waiter, waiting) = oneshot::channel();
        let mut state = self.lock();
        if let Some(lane) = state.lanes.get_mut(plugin) {
            lane.root_jobs.push_back(waiter);
        }
        // What can run now does not wait, so it is not counted.
        let started: Vec<_> = std::iter::from_fn(|| state.next(self.max_active_jobs)).collect();
        // Jobs of one plugin start in order: if this one waits, it is the last.
        let is_refused = state.queued_jobs() > u64::from(self.max_queued_jobs)
            && state
                .lanes
                .get_mut(plugin)
                .is_some_and(|lane| lane.root_jobs.pop_back().is_some());
        drop(state);
        for (waiter, taken) in started {
            self.grant(waiter, taken);
        }
        if is_refused {
            return Err(CallError::retryable(
                code::QUEUE_FULL,
                format!(
                    "[plugins] max_queued_jobs = {} is reached; try again later",
                    self.max_queued_jobs
                ),
            ));
        }
        Ok(Waiting(waiting))
    }

    /// Start a call at once or not at all: a request, or work a plugin starts
    /// for itself.
    ///
    /// # Errors
    /// Fails if no slot is free.
    pub fn immediate(self: &Arc<Self>, plugin: &PackageId, slot: Slot) -> Result<Permit> {
        let counted = slot == Slot::Job;
        let mut state = self.lock();
        let instance_full = counted && state.active_jobs >= self.max_active_jobs;
        let free = state
            .lanes
            .get(plugin)
            .is_some_and(|lane| lane.is_free(slot));
        if instance_full || !free {
            return Err(CallError::retryable(
                code::QUEUE_FULL,
                format!("{plugin} is busy; its limits are in its settings"),
            ));
        }
        let taken = state.take(plugin, slot, counted);
        drop(state);
        Ok(Arc::clone(self).permit(taken))
    }

    /// Wait for a slot of the called plugin only.
    pub fn nested(self: &Arc<Self>, plugin: &PackageId, slot: Slot) -> Waiting {
        let (waiter, waiting) = oneshot::channel();
        if let Some(lane) = self.lock().lanes.get_mut(plugin) {
            lane.nested(slot).push_back(waiter);
        }
        self.dispatch();
        Waiting(waiting)
    }

    const fn permit(self: Arc<Self>, taken: Taken) -> Permit {
        Permit {
            scheduler: self,
            taken,
        }
    }

    /// Start everything that fits now.
    fn dispatch(self: &Arc<Self>) {
        loop {
            let next = self.lock().next(self.max_active_jobs);
            let Some((waiter, taken)) = next else {
                return;
            };
            self.grant(waiter, taken);
        }
    }

    /// Call this without the lock: if the waiter just left, its permit is
    /// dropped here, and that locks too.
    fn grant(self: &Arc<Self>, waiter: Waiter, taken: Taken) {
        drop(waiter.send(Arc::clone(self).permit(taken)));
    }
}

impl State {
    fn take(&mut self, plugin: &PackageId, slot: Slot, counted: bool) -> Taken {
        if let Some(lane) = self.lanes.get_mut(plugin) {
            let active = lane.active(slot);
            *active = active.saturating_add(1);
        }
        if counted {
            self.active_jobs = self.active_jobs.saturating_add(1);
        }
        Taken {
            plugin: plugin.clone(),
            slot,
            counted,
        }
    }

    fn give_back(&mut self, taken: &Taken) {
        if let Some(lane) = self.lanes.get_mut(&taken.plugin) {
            let active = lane.active(taken.slot);
            *active = active.saturating_sub(1);
        }
        if taken.counted {
            self.active_jobs = self.active_jobs.saturating_sub(1);
        }
    }

    /// First jobs that wait, without those whose caller has left.
    fn queued_jobs(&mut self) -> u64 {
        self.lanes.values_mut().fold(0, |queued, lane| {
            lane.root_jobs.retain(|waiter| !waiter.is_closed());
            let waiting = u64::try_from(lane.root_jobs.len()).unwrap_or(u64::MAX);
            queued.saturating_add(waiting)
        })
    }

    /// Take the slots for the next call that may start.
    fn next(&mut self, max_active_jobs: u64) -> Option<(Waiter, Taken)> {
        let plugins: Vec<PackageId> = self.lanes.keys().cloned().collect();
        for plugin in &plugins {
            for slot in [Slot::Job, Slot::Request] {
                let waiter = self.lanes.get_mut(plugin).and_then(|lane| {
                    let free = lane.is_free(slot);
                    next_waiter(lane.nested(slot), free)
                });
                if let Some(waiter) = waiter {
                    return Some((waiter, self.take(plugin, slot, false)));
                }
            }
        }
        if self.active_jobs >= max_active_jobs {
            return None;
        }
        // Take turns, starting after the plugin that was served last.
        let start = self
            .last_served
            .as_ref()
            .map_or(0, |last| plugins.partition_point(|plugin| plugin <= last));
        for plugin in plugins.iter().skip(start).chain(plugins.iter().take(start)) {
            let waiter = self.lanes.get_mut(plugin).and_then(|lane| {
                let free = lane.is_free(Slot::Job);
                next_waiter(&mut lane.root_jobs, free)
            });
            if let Some(waiter) = waiter {
                self.last_served = Some(plugin.clone());
                return Some((waiter, self.take(plugin, Slot::Job, true)));
            }
        }
        None
    }
}

/// The first waiter that is still there, if a slot is free.
fn next_waiter(queue: &mut VecDeque<Waiter>, free: bool) -> Option<Waiter> {
    while free && let Some(waiter) = queue.pop_front() {
        if !waiter.is_closed() {
            return Some(waiter);
        }
    }
    None
}

#[cfg(test)]
#[path = "../../tests/unit/plugins/scheduler.rs"]
mod tests;
