//! One run of the guest: a fresh instance with its own limits, which ends
//! together with everything it started.

use std::{
    collections::HashMap,
    fmt,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

use tokio::time::sleep;
use tokio_util::sync::CancellationToken;
use wasmtime::{
    ResourceLimiter, Store, UpdateDeadline,
    component::{Resource, ResourceTable},
};

use super::{
    Entry, Program,
    bindings::rusthost::app::{http, types},
};
use crate::{
    app::{
        App,
        database::Transaction,
        files::NewFile,
        web::{
            forms::{BodyReader, Form, FormKind},
            sessions::Visitor,
        },
    },
    plugins::plugin::lock,
};

pub use http::{Content, Request as GuestRequest, Response as GuestResponse};

/// How long a stopped call may take to clean up. Its own code stops at the next
/// tick and most host calls return at once. The longest is a plugin that does
/// not react: five seconds to cancel, and five more to find out whether it is
/// still there. Only then is it stopped, which must not be cut off.
pub const CLEAN_UP: Duration = Duration::from_secs(12);
/// Tables, and the parts a component consists of. Provisional.
pub(super) const MAX_TABLE_ELEMENTS: usize = 100_000;
pub(super) const MAX_PARTS: usize = 100;

/// What one call may use.
#[derive(Debug, Clone, Copy)]
pub struct Budget {
    /// In code of the guest.
    pub handler_time: Duration,
    /// From start to end, without the time an upload takes.
    pub total_time: Duration,
    pub memory: usize,
}

/// Why a call gave no answer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Failure {
    HandlerTime,
    TotalTime,
    Memory,
    Cancelled,
    Trapped(String),
}

impl fmt::Display for Failure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::HandlerTime => f.write_str("handler_time is used up"),
            Self::TotalTime => f.write_str("request_timeout has passed"),
            Self::Memory => f.write_str("handler_memory is used up"),
            Self::Cancelled => f.write_str("it was cancelled"),
            Self::Trapped(reason) => f.write_str(reason),
        }
    }
}

impl std::error::Error for Failure {}

/// The body of a request, read at most once.
pub enum RequestBody {
    /// A positive read commits to streaming and clears the possible form kind.
    Stream {
        reader: BodyReader,
        kind: Option<FormKind>,
    },
    /// Read before the handler ran, to find the token in it.
    Parsed(Form),
    /// A form has been taken, or a read is in progress.
    Spent,
}

/// A transaction that the guest has not ended yet.
pub struct OpenTransaction {
    pub transaction: Option<Transaction>,
    /// Uploads that are kept if it is committed.
    pub keeps: Vec<Arc<NewFile>>,
}

/// Measures the total time of a call, and stands still during an upload.
#[derive(Clone)]
pub struct Clock(Arc<Mutex<Uploading>>);

struct Uploading {
    started: Instant,
    spent: Duration,
    since: Option<Instant>,
}

impl Clock {
    fn new() -> Self {
        Self(Arc::new(Mutex::new(Uploading {
            started: Instant::now(),
            spent: Duration::ZERO,
            since: None,
        })))
    }

    pub fn pause(&self) {
        lock(&self.0).since = Some(Instant::now());
    }

    pub fn resume(&self) {
        let mut uploading = lock(&self.0);
        if let Some(since) = uploading.since.take() {
            uploading.spent = uploading.spent.saturating_add(since.elapsed());
        }
    }

    /// What is left of `limit`.
    fn left(&self, limit: Duration) -> Duration {
        let uploading = lock(&self.0);
        let paused = uploading.since.map_or(Duration::ZERO, |at| at.elapsed());
        let used = uploading
            .started
            .elapsed()
            .saturating_sub(uploading.spent)
            .saturating_sub(paused);
        drop(uploading);
        limit.saturating_sub(used)
    }

    async fn expired(&self, limit: Duration) {
        loop {
            let left = self.left(limit);
            if left.is_zero() {
                return;
            }
            sleep(left.max(Duration::from_millis(1))).await;
        }
    }
}

/// Counts the memory of the whole instance.
struct Memory {
    used: usize,
    max: usize,
}

impl ResourceLimiter for Memory {
    fn memory_growing(
        &mut self,
        current: usize,
        desired: usize,
        _maximum: Option<usize>,
    ) -> wasmtime::Result<bool> {
        let used = self.used.saturating_add(desired.saturating_sub(current));
        if used > self.max {
            return Err(Failure::Memory.into());
        }
        self.used = used;
        Ok(true)
    }

    fn table_growing(
        &mut self,
        _current: usize,
        desired: usize,
        _maximum: Option<usize>,
    ) -> wasmtime::Result<bool> {
        if desired > MAX_TABLE_ELEMENTS {
            return Err(Failure::Memory.into());
        }
        Ok(true)
    }

    fn instances(&self) -> usize {
        MAX_PARTS
    }

    fn tables(&self) -> usize {
        MAX_PARTS
    }

    fn memories(&self) -> usize {
        MAX_PARTS
    }
}

/// Everything that belongs to one call. Dropping it rolls back an open
/// transaction and deletes uploads that were not kept.
pub struct Call {
    /// `None` while the component is only tried out: nothing answers then.
    pub app: Option<Arc<App>>,
    pub visitor: Option<Visitor>,
    pub uploads: HashMap<String, Arc<NewFile>>,
    pub cancel: CancellationToken,
    pub clock: Clock,
    pub table: ResourceTable,
    /// Transactions that keep the only writing connection.
    pub transactions: u32,
    pub body_too_large: bool,
    /// Bytes this call wrote to the log.
    pub logged: usize,
    memory: Memory,
    /// Time spent in host calls, which is not charged to the guest.
    waited: Duration,
}

impl Call {
    pub fn new(app: Option<Arc<App>>, visitor: Option<Visitor>, cancel: CancellationToken) -> Self {
        Self {
            app,
            visitor,
            uploads: HashMap::new(),
            cancel,
            clock: Clock::new(),
            table: ResourceTable::new(),
            transactions: 0,
            body_too_large: false,
            logged: 0,
            memory: Memory { used: 0, max: 0 },
            waited: Duration::ZERO,
        }
    }

    /// Host calls are not charged to the guest, and give it no extra time.
    pub fn charge_wait(&mut self, since: Instant) {
        self.waited = self.waited.saturating_add(since.elapsed());
    }
}

/// What a call came to, with what is left of it.
pub struct Ended<T> {
    pub result: Result<Result<T, types::Error>, Failure>,
    pub call: Call,
}

impl Program {
    fn store(&self, mut call: Call, budget: Budget) -> (Store<Call>, super::Ticking<'_>) {
        call.memory.max = budget.memory;
        let mut store = Store::new(&self.engine, call);
        store.limiter(|call| &mut call.memory);
        let started = Instant::now();
        store.set_epoch_deadline(1);
        store.epoch_deadline_callback(move |context| {
            let call = context.data();
            if call.cancel.is_cancelled() {
                return Err(Failure::Cancelled.into());
            }
            if started.elapsed().saturating_sub(call.waited) >= budget.handler_time {
                return Err(Failure::HandlerTime.into());
            }
            Ok(UpdateDeadline::Yield(1))
        });
        (store, self.ticker.enter())
    }

    /// Run the private startup selector without an application, visitor or
    /// request body. No host capability (including jobs and logs) is attached.
    pub async fn check_startup(
        &self,
        mut budget: Budget,
        selector: Option<&str>,
    ) -> Result<(), Failure> {
        budget.total_time = budget.total_time.min(Duration::from_secs(5));
        budget.handler_time = budget.handler_time.min(budget.total_time);
        let Some(route) = selector else {
            return self.try_out(budget).await;
        };
        let call = Call::new(None, None, CancellationToken::new());
        let request = |body| GuestRequest {
            route: route.to_owned(),
            method: "CHECK".to_owned(),
            path: String::new(),
            params: Vec::new(),
            query: Vec::new(),
            headers: Vec::new(),
            https: false,
            body,
        };
        let result = self
            .request(call, budget, RequestBody::Spent, request)
            .await
            .result?;
        match result {
            Ok(response) if (200..300).contains(&response.status) => Ok(()),
            Ok(response) => Err(Failure::Trapped(format!(
                "startup selector {route} returned status {}",
                response.status
            ))),
            Err(_) => Err(Failure::Trapped(format!(
                "startup selector {route} returned an error. Host services are disabled during this check"
            ))),
        }
    }

    /// Create an instance and drop it, to see that it can be created. None of
    /// its host calls has any effect.
    async fn try_out(&self, budget: Budget) -> Result<(), Failure> {
        let call = Call::new(None, None, CancellationToken::new());
        let (cancel, clock) = (call.cancel.clone(), call.clock.clone());
        let (mut store, _tick) = self.store(call, budget);
        let work = async {
            match &self.entry {
                Entry::Requests(entry) => entry.instantiate_async(&mut store).await.map(drop),
                Entry::RequestsAndTasks(entry) => {
                    entry.instantiate_async(&mut store).await.map(drop)
                }
            }
        };
        supervise(work, budget, &clock, &cancel).await
    }

    pub async fn request(
        &self,
        mut call: Call,
        budget: Budget,
        body: RequestBody,
        request: impl FnOnce(Resource<RequestBody>) -> GuestRequest,
    ) -> Ended<GuestResponse> {
        let body = match call.table.push(body) {
            Ok(body) => body,
            Err(error) => {
                return Ended {
                    result: Err(Failure::Trapped(error.to_string())),
                    call,
                };
            }
        };
        let request = request(body);
        let (cancel, clock) = (call.cancel.clone(), call.clock.clone());
        let (mut store, _tick) = self.store(call, budget);
        let work = async {
            match &self.entry {
                Entry::Requests(entry) => {
                    let app = entry.instantiate_async(&mut store).await?;
                    app.call_handle(&mut store, &request).await
                }
                Entry::RequestsAndTasks(entry) => {
                    let app = entry.instantiate_async(&mut store).await?;
                    app.call_handle(&mut store, &request).await
                }
            }
        };
        let result = supervise(work, budget, &clock, &cancel).await;
        Ended {
            result,
            call: store.into_data(),
        }
    }

    pub async fn task(&self, call: Call, budget: Budget, name: &str, payload: &str) -> Ended<()> {
        let (cancel, clock) = (call.cancel.clone(), call.clock.clone());
        let (mut store, _tick) = self.store(call, budget);
        let work = async {
            let Entry::RequestsAndTasks(entry) = &self.entry else {
                return Err(wasmtime::Error::msg("the application has no tasks"));
            };
            let app = entry.instantiate_async(&mut store).await?;
            app.call_run_task(&mut store, name, payload).await
        };
        let result = supervise(work, budget, &clock, &cancel).await;
        Ended {
            result,
            call: store.into_data(),
        }
    }
}

/// Run a guest until it ends, is cancelled or runs out of time. It is stopped
/// rather than dropped, so nothing it asked for goes on without it.
async fn supervise<T>(
    work: impl Future<Output = wasmtime::Result<T>>,
    budget: Budget,
    clock: &Clock,
    cancel: &CancellationToken,
) -> Result<T, Failure> {
    let mut work = std::pin::pin!(work);
    let reason = tokio::select! {
        biased;
        () = cancel.cancelled() => Failure::Cancelled,
        () = clock.expired(budget.total_time) => Failure::TotalTime,
        result = &mut work => return result.map_err(|error| explain(&error)),
    };
    cancel.cancel();
    if tokio::time::timeout(CLEAN_UP, &mut work).await.is_err() {
        log::error!("A call of the application did not stop in time and was dropped");
    }
    Err(reason)
}

fn explain(error: &wasmtime::Error) -> Failure {
    error
        .downcast_ref::<Failure>()
        .cloned()
        .unwrap_or_else(|| Failure::Trapped(format!("{error:#}")))
}
