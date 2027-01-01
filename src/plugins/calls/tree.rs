//! A first call and every call between plugins made beneath it.
//!
//! The whole tree shares one deadline, one output budget and one caller, so
//! calling another plugin never gains time, space or rights.

use std::{
    collections::HashMap,
    sync::{
        Arc, Mutex, MutexGuard, PoisonError,
        atomic::{AtomicU32, Ordering},
    },
    time::Duration,
};

use rusthost_package::{id::PackageId, manifest::OperationKind};
use rusthost_plugin::protocol::Caller;
use tokio::time::Instant;
use tokio_util::{sync::CancellationToken, task::TaskTracker};

use crate::host::config::PluginsConfig;
use crate::plugins::{
    failure::{CallError, Result, code, refuse},
    jobs::files::JobFolder,
};

#[derive(Default)]
struct Usage {
    open: u32,
    made: u32,
    /// Bytes on disk by job folder.
    output: HashMap<String, u64>,
}

pub struct Tree {
    pub caller: Caller,
    pub deadline: Instant,
    max_output: u64,
    limits: PluginsConfig,
    /// Calls between plugins open in the whole instance.
    instance: Arc<AtomicU32>,
    usage: Mutex<Usage>,
    /// All temporary directories of one operator job, including nested calls.
    pub(super) cleanup: Option<TaskTracker>,
}

/// One running or waiting call in a tree.
pub struct CallContext {
    pub tree: Arc<Tree>,
    /// Every plugin from the first call to this one.
    pub chain: Vec<PackageId>,
    /// Levels below the first call.
    pub depth: u32,
    pub kind: OperationKind,
    /// The job's private folder. A request has none.
    pub folder: Option<Arc<JobFolder>>,
    pub deadline: Instant,
    pub cancel: CancellationToken,
}

impl Tree {
    pub fn new(
        caller: Caller,
        timeout: Duration,
        max_output: u64,
        limits: PluginsConfig,
        instance: Arc<AtomicU32>,
        cleanup: Option<TaskTracker>,
    ) -> Arc<Self> {
        let now = Instant::now();
        Arc::new(Self {
            caller,
            deadline: now.checked_add(timeout).unwrap_or(now),
            max_output,
            limits,
            instance,
            usage: Mutex::default(),
            cleanup,
        })
    }

    fn lock(&self) -> MutexGuard<'_, Usage> {
        self.usage.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Record the size of one job folder. Returns whether the tree as a whole
    /// is still within its budget.
    pub fn record_output(&self, job: &str, bytes: u64) -> bool {
        let mut usage = self.lock();
        usage.output.insert(job.to_owned(), bytes);
        let total = total(&usage);
        drop(usage);
        total <= self.max_output
    }

    pub fn forget_output(&self, job: &str) {
        self.lock().output.remove(job);
    }

    pub fn output_left(&self) -> u64 {
        self.max_output.saturating_sub(total(&self.lock()))
    }

    pub fn output_exceeded(&self) -> CallError {
        refuse(
            code::LIMIT_EXCEEDED,
            format!(
                "the files exceed max_job_output = {}",
                rusthost_package::units::format_size(self.max_output)
            ),
        )
    }

    /// Calls between plugins made so far.
    pub fn nested_calls(&self) -> u32 {
        self.lock().made
    }
}

fn total(usage: &Usage) -> u64 {
    usage
        .output
        .values()
        .fold(0, |sum, bytes| sum.saturating_add(*bytes))
}

/// Counts one call between plugins as open until dropped.
pub struct NestedGuard(Arc<Tree>);

impl Drop for NestedGuard {
    fn drop(&mut self) {
        let mut usage = self.0.lock();
        usage.open = usage.open.saturating_sub(1);
        drop(usage);
        self.0.instance.fetch_sub(1, Ordering::SeqCst);
    }
}

impl CallContext {
    /// Refuse a call that would exceed a limit or could wait for itself.
    /// Nothing here ever waits.
    ///
    /// # Errors
    /// Names the limit.
    pub fn check_child(&self, target: &PackageId, kind: OperationKind) -> Result<()> {
        if self.chain.contains(target) {
            return Err(refuse(
                code::LIMIT_EXCEEDED,
                format!("{target} is already working on this call and cannot be called again"),
            ));
        }
        if self.kind == OperationKind::Request && kind != OperationKind::Request {
            return Err(refuse(
                code::INVALID_ARGUMENTS,
                "a request may only call other requests",
            ));
        }
        Ok(())
    }

    /// Reserve the child's place before creating its task.
    pub fn enter_nested(&self) -> Result<NestedGuard> {
        let exceeded = |name: &str, value: u32| {
            Err(refuse(
                code::LIMIT_EXCEEDED,
                format!("[plugins] {name} = {value} is reached"),
            ))
        };
        let tree = &self.tree;
        let limits = &tree.limits;
        if self.depth >= limits.call_depth {
            return exceeded("max_call_depth", limits.call_depth);
        }
        let mut usage = tree.lock();
        if usage.open >= limits.nested_per_tree {
            return exceeded("max_nested_per_tree", limits.nested_per_tree);
        }
        if usage.made >= limits.calls_per_tree {
            return exceeded("max_calls_per_tree", limits.calls_per_tree);
        }
        let max = limits.nested_calls();
        let entered = tree
            .instance
            .try_update(Ordering::SeqCst, Ordering::SeqCst, |open| {
                (open < max).then(|| open.saturating_add(1))
            });
        if entered.is_err() {
            return Err(CallError::retryable(
                code::QUEUE_FULL,
                format!("[plugins] max_nested_calls = {max} is reached"),
            ));
        }
        usage.open = usage.open.saturating_add(1);
        usage.made = usage.made.saturating_add(1);
        drop(usage);
        Ok(NestedGuard(Arc::clone(tree)))
    }
}
