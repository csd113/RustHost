//! Which call may run now.
//!
//! A first call takes an instance slot and a slot of its plugin together, so
//! it never holds one while waiting for the other. A call between plugins
//! waits only for a slot of the called plugin and goes ahead of first calls.
//! Plugins cannot depend on each other in a cycle, so no wait can.
//!
//! Jobs and tasks of the application wait here as well. They also need one of
//! the application's own slots, and a task needs nothing else.

use std::{
    collections::{BTreeMap, VecDeque},
    ops::Bound::{Excluded, Unbounded},
    sync::{Arc, Mutex, MutexGuard, PoisonError},
};

use rusthost_package::id::PackageId;
use tokio::sync::oneshot;

use crate::host::config::PluginsConfig;
use crate::plugins::failure::{CallError, Result, code};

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

/// How many jobs and tasks the application may have.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AppShare {
    pub active: u64,
    pub queued: u64,
}

type Waiter = oneshot::Sender<Permit>;

/// A first job that waits.
struct Root {
    waiter: Waiter,
    by_app: bool,
    /// Counts up, to compare jobs in different queues.
    order: u64,
}

impl Root {
    fn is_waiting(&self) -> bool {
        !self.waiter.is_closed()
    }
}

/// Who starts a first job, and where it runs.
#[derive(Clone, Copy)]
enum Start<'a> {
    Operator(&'a PackageId),
    AppJob(&'a PackageId),
    AppTask,
}

#[derive(Default)]
struct Lane {
    active_jobs: u64,
    active_requests: u64,
    capacity: Option<Capacity>,
    nested_jobs: VecDeque<Waiter>,
    nested_requests: VecDeque<Waiter>,
    root_jobs: VecDeque<Root>,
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

#[derive(Default)]
struct AppQueue {
    share: Option<AppShare>,
    active: u64,
    tasks: VecDeque<Root>,
}

struct State {
    lanes: BTreeMap<PackageId, Lane>,
    /// First jobs running in the whole instance.
    active_jobs: u64,
    /// The plugin that last started a first job; the next one has priority.
    last_served: Option<PackageId>,
    app: AppQueue,
    orders: u64,
}

pub struct Scheduler {
    max_active_jobs: u64,
    /// First jobs that may wait at once, for all plugins together.
    max_queued_jobs: u32,
    state: Mutex<State>,
}

struct Taken {
    /// `None` for a task of the application.
    plugin: Option<PackageId>,
    slot: Slot,
    /// Also holds an instance job slot.
    counted: bool,
    /// Also holds a slot of the application.
    by_app: bool,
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
                app: AppQueue::default(),
                orders: 0,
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

    /// Accept jobs and tasks of the application.
    pub fn open_app(self: &Arc<Self>, share: AppShare) {
        self.lock().app.share = Some(share);
        self.dispatch();
    }

    /// Stop starting work of the application and fail what waits.
    pub fn close_app(&self) {
        let mut state = self.lock();
        state.app.share = None;
        state.app.tasks.clear();
        for lane in state.lanes.values_mut() {
            lane.root_jobs.retain(|root| !root.by_app);
        }
    }

    /// Start a first job, or queue it if no slot is free.
    ///
    /// # Errors
    /// Fails at once if it would have to wait and too many do already.
    pub fn root_job(self: &Arc<Self>, plugin: &PackageId) -> Result<Waiting> {
        self.enqueue(Start::Operator(plugin), false)
    }

    /// The same for the application: a job of `plugin`, or one of its own
    /// tasks. Work that was accepted before is queued however many wait.
    ///
    /// # Errors
    /// Fails at once if it would have to wait and too many do already.
    pub fn app_job(
        self: &Arc<Self>,
        plugin: Option<&PackageId>,
        was_accepted: bool,
    ) -> Result<Waiting> {
        self.enqueue(plugin.map_or(Start::AppTask, Start::AppJob), was_accepted)
    }

    fn enqueue(self: &Arc<Self>, start: Start<'_>, was_accepted: bool) -> Result<Waiting> {
        let (waiter, waiting) = oneshot::channel();
        let mut state = self.lock();
        let order = state.orders;
        state.orders = order.saturating_add(1);
        if let Some(queue) = state.queue(start) {
            queue.push_back(Root {
                waiter,
                by_app: !matches!(start, Start::Operator(_)),
                order,
            });
        }
        // What can run now does not wait, so it is not counted.
        let started: Vec<_> = std::iter::from_fn(|| state.next(self.max_active_jobs)).collect();
        let full = if was_accepted {
            None
        } else {
            self.full_queue(&mut state, start)
        };
        // Only if this very job is one of those that wait.
        let refused = full.filter(|_| {
            state
                .queue(start)
                .is_some_and(|queue| queue.pop_back_if(|last| last.order == order).is_some())
        });
        drop(state);
        for (waiter, taken) in started {
            self.grant(waiter, taken);
        }
        refused.map_or(Ok(Waiting(waiting)), |limit| {
            Err(CallError::retryable(
                code::QUEUE_FULL,
                format!("{limit} is reached; try again later"),
            ))
        })
    }

    /// The limit that is exceeded by the jobs that wait now.
    fn full_queue(&self, state: &mut State, start: Start<'_>) -> Option<String> {
        let (of_plugins, of_app) = state.queued_jobs();
        if !matches!(start, Start::Operator(_))
            && let Some(share) = state.app.share
            && of_app > share.queued
        {
            return Some(format!(
                "max_queued_jobs = {} of the application",
                share.queued
            ));
        }
        let is_full =
            !matches!(start, Start::AppTask) && of_plugins > u64::from(self.max_queued_jobs);
        is_full.then(|| format!("[plugins] max_queued_jobs = {}", self.max_queued_jobs))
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
        let taken = state.take(plugin.clone(), slot, counted);
        drop(state);
        Ok(Arc::clone(self).permit(taken))
    }

    /// Wait for a slot of the called plugin only.
    pub fn nested(self: &Arc<Self>, plugin: &PackageId, slot: Slot) -> Waiting {
        let (waiter, waiting) = oneshot::channel();
        if let Some(lane) = self.lock().open_lane(plugin) {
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
    // A closed lane remains for returning permits, never for new waiters.
    fn open_lane(&mut self, plugin: &PackageId) -> Option<&mut Lane> {
        self.lanes
            .get_mut(plugin)
            .filter(|lane| lane.capacity.is_some())
    }

    fn queue(&mut self, start: Start<'_>) -> Option<&mut VecDeque<Root>> {
        match start {
            Start::AppJob(_) | Start::AppTask if self.app.share.is_none() => None,
            Start::Operator(plugin) | Start::AppJob(plugin) => {
                Some(&mut self.open_lane(plugin)?.root_jobs)
            }
            Start::AppTask => Some(&mut self.app.tasks),
        }
    }

    fn take(&mut self, plugin: PackageId, slot: Slot, counted: bool) -> Taken {
        if let Some(lane) = self.lanes.get_mut(&plugin) {
            let active = lane.active(slot);
            *active = active.saturating_add(1);
        }
        if counted {
            self.active_jobs = self.active_jobs.saturating_add(1);
        }
        Taken {
            plugin: Some(plugin),
            slot,
            counted,
            by_app: false,
        }
    }

    fn give_back(&mut self, taken: &Taken) {
        if let Some(plugin) = &taken.plugin
            && let Some(lane) = self.lanes.get_mut(plugin)
        {
            let active = lane.active(taken.slot);
            *active = active.saturating_sub(1);
        }
        if taken.counted {
            self.active_jobs = self.active_jobs.saturating_sub(1);
        }
        if taken.by_app {
            self.app.active = self.app.active.saturating_sub(1);
        }
    }

    /// First jobs that wait, without those whose caller has left: jobs of
    /// plugins, and everything of the application.
    fn queued_jobs(&mut self) -> (u64, u64) {
        let count = |roots: usize| u64::try_from(roots).unwrap_or(u64::MAX);
        self.app.tasks.retain(Root::is_waiting);
        let mut of_plugins = 0_u64;
        let mut of_app = count(self.app.tasks.len());
        for lane in self.lanes.values_mut() {
            lane.root_jobs.retain(Root::is_waiting);
            of_plugins = of_plugins.saturating_add(count(lane.root_jobs.len()));
            let by_app = lane.root_jobs.iter().filter(|root| root.by_app).count();
            of_app = of_app.saturating_add(count(by_app));
        }
        (of_plugins, of_app)
    }

    /// Take the slots for the next call that may start.
    fn next(&mut self, max_active_jobs: u64) -> Option<(Waiter, Taken)> {
        for (plugin, lane) in &mut self.lanes {
            for slot in [Slot::Job, Slot::Request] {
                let free = lane.is_free(slot);
                if let Some(waiter) = next_waiter(lane.nested(slot), free) {
                    let plugin = plugin.clone();
                    return Some((waiter, self.take(plugin, slot, false)));
                }
            }
        }
        self.next_root(max_active_jobs)
    }

    /// Take the slots for the next first job or task.
    fn next_root(&mut self, max_active_jobs: u64) -> Option<(Waiter, Taken)> {
        let has_app_slot = self
            .app
            .share
            .is_some_and(|share| self.app.active < share.active);
        self.app.tasks.retain(Root::is_waiting);
        let task = self.app.tasks.front().filter(|_| has_app_slot);
        // Take turns, starting after the plugin that was served last.
        let ready = |(plugin, lane): (&PackageId, &mut Lane)| {
            if !lane.is_free(Slot::Job) {
                return None;
            }
            lane.root_jobs.retain(Root::is_waiting);
            let place = lane
                .root_jobs
                .iter()
                .position(|root| has_app_slot || !root.by_app)?;
            let root = lane.root_jobs.get(place)?;
            Some((plugin.clone(), place, root.by_app, root.order))
        };
        let job = if self.active_jobs >= max_active_jobs {
            None
        } else if let Some(last) = &self.last_served {
            self.lanes
                .range_mut((Excluded(last), Unbounded))
                .find_map(ready)
                .or_else(|| self.lanes.range_mut(..=last).find_map(ready))
        } else {
            self.lanes.iter_mut().find_map(ready)
        };
        // The application's own work starts in the order it was asked for.
        if let Some(task) = task
            && job
                .as_ref()
                .is_none_or(|(_, _, by_app, order)| *by_app && task.order < *order)
        {
            let root = self.app.tasks.pop_front()?;
            self.app.active = self.app.active.saturating_add(1);
            let taken = Taken {
                plugin: None,
                slot: Slot::Job,
                counted: false,
                by_app: true,
            };
            return Some((root.waiter, taken));
        }
        let (plugin, place, by_app, _) = job?;
        let root = self.lanes.get_mut(&plugin)?.root_jobs.remove(place)?;
        self.last_served = Some(plugin.clone());
        if by_app {
            self.app.active = self.app.active.saturating_add(1);
        }
        let taken = Taken {
            by_app,
            ..self.take(plugin, Slot::Job, true)
        };
        Some((root.waiter, taken))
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
