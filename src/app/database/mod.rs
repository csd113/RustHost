//! The private `SQLite` database of an application.
//!
//! One writer and a few readers have a thread each, so no statement runs on a
//! Tokio worker. A transaction keeps the writer until it ends. Cancelling a
//! call interrupts the statement it is running or its wait for a lock, and the
//! caller waits for that: nothing goes on behind the back of an ended call.

mod guard;
pub mod migrations;
mod schema;
pub mod snapshot;

use std::{
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex, PoisonError,
        atomic::{AtomicBool, Ordering},
        mpsc,
    },
    thread::JoinHandle,
    time::Duration,
};

use rusqlite::{
    Connection, ErrorCode, OpenFlags,
    config::DbConfig,
    limits::Limit,
    types::{Value, ValueRef},
};
use tokio::sync::oneshot;
use tokio_util::sync::CancellationToken;

use crate::plugins::{
    failure::{CONFLICT, CallError, Result, code, failed, refuse},
    plugin::lock,
};
use guard::Guard;

pub const FILE: &str = "database.sqlite";

// Provisional bounds of one statement.
const READERS: usize = 4;
const MAX_ROWS: usize = 10_000;
const MAX_RESULT_BYTES: usize = 8 * 1024 * 1024;
const MAX_VALUE_BYTES: i32 = 16 * 1024 * 1024;
const MAX_SQL_BYTES: i32 = 1024 * 1024;
/// Of all databases together. A statement can hold many large values at once.
const MAX_MEMORY: u32 = 256 * 1024 * 1024;
/// Pages above the quota with which core can still record how a job ended.
const SPARE_PAGES: u32 = 256;
/// `SQLite` instructions between two looks at the cancellation.
const CHECK_INTERVAL: i32 = 1_000;
/// How often a statement tries again to get a lock that another program holds:
/// for about five seconds.
const LOCK_INTERVAL: Duration = Duration::from_millis(10);
const LOCK_TRIES: i32 = 500;

pub struct Rows {
    pub columns: Vec<String>,
    pub rows: Vec<Vec<Value>>,
}

/// The cancellation of the call that a connection works for at the moment.
#[derive(Clone, Default)]
struct Watched(Arc<Mutex<Option<CancellationToken>>>);

impl Watched {
    fn set(&self, cancel: Option<CancellationToken>) {
        *lock(&self.0) = cancel;
    }

    fn is_cancelled(&self) -> bool {
        lock(&self.0)
            .as_ref()
            .is_some_and(CancellationToken::is_cancelled)
    }
}

/// One connection and what its callbacks see.
pub struct Link {
    pub connection: Connection,
    guard: Arc<Guard>,
    watched: Watched,
    max_bytes: u64,
}

impl Link {
    fn open(path: &Path, writes: bool, max_bytes: u64) -> rusqlite::Result<Self> {
        let access = if writes {
            OpenFlags::SQLITE_OPEN_READ_WRITE
        } else {
            OpenFlags::SQLITE_OPEN_READ_ONLY
        };
        let connection =
            Connection::open_with_flags(path, access | OpenFlags::SQLITE_OPEN_NO_MUTEX)?;
        connection.set_db_config(DbConfig::SQLITE_DBCONFIG_DEFENSIVE, true)?;
        connection.set_db_config(DbConfig::SQLITE_DBCONFIG_TRUSTED_SCHEMA, false)?;
        connection.set_db_config(DbConfig::SQLITE_DBCONFIG_ENABLE_FKEY, true)?;
        connection.set_limit(Limit::SQLITE_LIMIT_LENGTH, MAX_VALUE_BYTES)?;
        connection.set_limit(Limit::SQLITE_LIMIT_SQL_LENGTH, MAX_SQL_BYTES)?;
        connection.set_limit(Limit::SQLITE_LIMIT_ATTACHED, 0)?;
        connection.query_row(
            &format!("PRAGMA hard_heap_limit = {MAX_MEMORY}"),
            (),
            |_| Ok(()),
        )?;
        let mut link = Self {
            connection,
            guard: Arc::default(),
            watched: Watched::default(),
            max_bytes,
        };
        let guard = Arc::clone(&link.guard);
        link.connection
            .authorizer(Some(move |context: rusqlite::hooks::AuthContext<'_>| {
                guard.check(&context)
            }))?;
        let watched = link.watched.clone();
        link.connection
            .progress_handler(CHECK_INTERVAL, Some(move || watched.is_cancelled()))?;
        // The timeout of SQLite itself would go on after a cancellation.
        let watched = link.watched.clone();
        link.connection.busy_handler(Some(move |tries| {
            std::thread::sleep(LOCK_INTERVAL);
            tries < LOCK_TRIES && !watched.is_cancelled()
        }))?;
        Ok(link)
    }

    /// Run SQL of the application, which cannot reach the reserved tables.
    fn as_guest<T>(
        &self,
        work: impl FnOnce(&Connection) -> std::result::Result<T, Problem>,
    ) -> Result<T> {
        self.guard.enter();
        let result = work(&self.connection);
        let altered = self.guard.leave();
        let value = result.map_err(|problem| self.describe(problem))?;
        if altered && let Err(problem) = schema::check_schema(&self.connection) {
            self.roll_back();
            return Err(refuse(code::NOT_APPROVED, problem));
        }
        Ok(value)
    }

    fn limit_pages(&self, spare: u32) -> rusqlite::Result<()> {
        let page: u32 = self
            .connection
            .query_row("PRAGMA page_size", (), |row| row.get(0))?;
        let pages = self
            .max_bytes
            .checked_div(page.into())
            .unwrap_or_default()
            .saturating_add(spare.into())
            .clamp(16, u32::MAX.into());
        self.connection
            .query_row(&format!("PRAGMA max_page_count = {pages}"), (), |_| Ok(()))
    }

    /// Let core write a little although the application has used up its quota.
    pub fn with_spare<T>(&mut self, work: impl FnOnce(&mut Self) -> Result<T>) -> Result<T> {
        self.limit_pages(SPARE_PAGES)
            .map_err(|error| self.explain(&error))?;
        let result = work(self);
        self.limit_pages(0).map_err(|error| self.explain(&error))?;
        result
    }

    fn roll_back(&self) {
        // SQLite has already done so after some errors.
        if !self.connection.is_autocommit()
            && let Err(error) = self.connection.execute_batch("ROLLBACK")
        {
            log::error!("An application's transaction could not be rolled back: {error}");
        }
    }

    /// Run work of core and the application in one transaction.
    pub fn in_transaction<T>(&mut self, work: impl FnOnce(&mut Self) -> Result<T>) -> Result<T> {
        self.connection
            .execute_batch("BEGIN IMMEDIATE")
            .map_err(|error| self.explain(&error))?;
        let result = work(self).and_then(|value| {
            if self.watched.is_cancelled() {
                return Err(cancelled());
            }
            self.connection
                .execute_batch("COMMIT")
                .map(|()| value)
                .map_err(|error| self.explain(&error))
        });
        if result.is_err() {
            self.roll_back();
        }
        result
    }

    /// Run one statement and return its rows.
    pub fn query(&self, sql: &str, params: Vec<Value>, only_reads: bool) -> Result<Rows> {
        self.as_guest(|connection| {
            let mut statement = prepare(connection, sql)?;
            if only_reads && !statement.readonly() {
                return Err(Problem::Refused("use execute to change data"));
            }
            check_params(&statement, &params)?;
            let columns: Vec<String> = statement.column_names().map(str::to_owned).collect();
            let count = columns.len();
            let mut found = statement.query(rusqlite::params_from_iter(params))?;
            let (mut rows, mut bytes) = (Vec::new(), 0_usize);
            while let Some(row) = found.next()? {
                if rows.len() >= MAX_ROWS {
                    return Err(Problem::TooMuch);
                }
                let mut values = Vec::with_capacity(count);
                for index in 0..count {
                    let value = row.get_ref(index)?;
                    // Before it is copied.
                    bytes = bytes.saturating_add(size(value));
                    if bytes > MAX_RESULT_BYTES {
                        return Err(Problem::TooMuch);
                    }
                    values.push(Value::try_from(value).map_err(rusqlite::Error::from)?);
                }
                rows.push(values);
            }
            Ok(Rows { columns, rows })
        })
    }

    /// Run one statement that changes data, inside a transaction.
    pub fn execute(&self, sql: &str, params: Vec<Value>) -> Result<u64> {
        let changed = self.as_guest(|connection| {
            let mut statement = prepare(connection, sql)?;
            check_params(&statement, &params)?;
            Ok(statement.execute(rusqlite::params_from_iter(params))?)
        })?;
        Ok(u64::try_from(changed).unwrap_or(u64::MAX))
    }

    fn describe(&self, problem: Problem) -> CallError {
        match problem {
            Problem::Refused(message) => refuse(code::INVALID_ARGUMENTS, message),
            Problem::Parameters { wanted, given } => refuse(
                code::INVALID_ARGUMENTS,
                format!("the statement has {wanted} parameters, but {given} values were given"),
            ),
            Problem::TooMuch => refuse(
                code::LIMIT_EXCEEDED,
                format!("a query may return {MAX_ROWS} rows and 8 MiB; use LIMIT"),
            ),
            Problem::Sql(error) => self.explain(&error),
        }
    }

    /// The error that the application sees.
    pub fn explain(&self, error: &rusqlite::Error) -> CallError {
        let text = error.to_string();
        match error.sqlite_error_code() {
            Some(ErrorCode::AuthorizationForStatementDenied) => refuse(
                code::NOT_APPROVED,
                format!("RustHost does not allow this statement: {text}"),
            ),
            Some(ErrorCode::OperationInterrupted) => {
                refuse(code::CANCELLED, "the statement was interrupted")
            }
            Some(ErrorCode::DiskFull) => refuse(
                code::LIMIT_EXCEEDED,
                format!(
                    "max_database = {} is reached, or the disk is full; the limit is in the application's settings",
                    rusthost_package::units::format_size(self.max_bytes)
                ),
            ),
            Some(ErrorCode::OutOfMemory) => refuse(
                code::LIMIT_EXCEEDED,
                "the statement needs too much memory; use smaller values or LIMIT",
            ),
            Some(ErrorCode::TooBig) => {
                refuse(code::LIMIT_EXCEEDED, "a value may have at most 16 MiB")
            }
            Some(ErrorCode::ConstraintViolation) => refuse(CONFLICT, text),
            Some(ErrorCode::DatabaseBusy) if self.watched.is_cancelled() => cancelled(),
            Some(ErrorCode::DatabaseBusy | ErrorCode::DatabaseLocked) => {
                CallError::retryable(code::UNAVAILABLE, "the database is busy")
            }
            Some(
                ErrorCode::SystemIoFailure
                | ErrorCode::DatabaseCorrupt
                | ErrorCode::NotADatabase
                | ErrorCode::CannotOpen,
            ) => {
                log::error!("An application's database failed: {text}");
                refuse(code::INTERNAL, "the database failed")
            }
            _ => refuse(code::INVALID_ARGUMENTS, text),
        }
    }
}

enum Problem {
    Refused(&'static str),
    Parameters { wanted: usize, given: usize },
    TooMuch,
    Sql(rusqlite::Error),
}

impl From<rusqlite::Error> for Problem {
    fn from(error: rusqlite::Error) -> Self {
        match error {
            rusqlite::Error::MultipleStatement => Self::Refused("use one statement for each call"),
            rusqlite::Error::Empty => Self::Refused("there is no statement"),
            rusqlite::Error::ExecuteReturnedResults => {
                Self::Refused("use query for a statement that returns rows")
            }
            error => Self::Sql(error),
        }
    }
}

/// Prepare the only statement in `sql`.
fn prepare<'a>(
    connection: &'a Connection,
    sql: &str,
) -> std::result::Result<rusqlite::Statement<'a>, Problem> {
    Ok(connection.prepare(sql)?)
}

fn check_params(
    statement: &rusqlite::Statement<'_>,
    params: &[Value],
) -> std::result::Result<(), Problem> {
    let (wanted, given) = (statement.parameter_count(), params.len());
    if wanted == given {
        Ok(())
    } else {
        Err(Problem::Parameters { wanted, given })
    }
}

/// What a value takes in a result, with its place in the row.
const fn size(value: ValueRef<'_>) -> usize {
    let content = match value {
        ValueRef::Null | ValueRef::Integer(_) | ValueRef::Real(_) => 0,
        ValueRef::Text(bytes) | ValueRef::Blob(bytes) => bytes.len(),
    };
    content.saturating_add(size_of::<Value>())
}

type Job = Box<dyn FnOnce(&mut Link) + Send>;

struct Worker(JoinHandle<()>);

impl Worker {
    fn start(
        name: &str,
        mut link: Link,
        next: impl Fn() -> Option<Job> + Send + 'static,
    ) -> std::io::Result<Self> {
        std::thread::Builder::new()
            .name(name.to_owned())
            .spawn(move || {
                while let Some(job) = next() {
                    job(&mut link);
                }
            })
            .map(Self)
    }
}

pub struct Database {
    write: Queue,
    read: Queue,
    /// Readers first: the last connection to close cleans up, and only the
    /// writer can.
    workers: Mutex<Vec<Worker>>,
}

/// Jobs for a thread, until it is closed.
struct Queue(Mutex<Option<mpsc::Sender<Job>>>);

impl Queue {
    const fn new(jobs: mpsc::Sender<Job>) -> Self {
        Self(Mutex::new(Some(jobs)))
    }

    fn close(&self) {
        drop(lock(&self.0).take());
    }

    fn send(&self, job: Job) -> Result<()> {
        lock(&self.0)
            .as_ref()
            .and_then(|queue| queue.send(job).ok())
            .ok_or_else(ended)
    }
}

/// Open the writing connection of the database in `folder`, and create the
/// file if there is none. Blocking.
///
/// # Errors
/// Fails without changing the file if its reserved tables are not as expected.
pub fn open_writer(folder: &Path, max_bytes: u64) -> Result<Link> {
    let path = file(folder);
    let safe = || {
        crate::storage::files::check_dir(folder)?;
        for suffix in ["", "-wal", "-shm", "-journal"] {
            crate::storage::files::check_private_file(&folder.join(format!("{FILE}{suffix}")))?;
        }
        Ok::<_, std::io::Error>(())
    };
    safe().map_err(failed("Unsafe database file"))?;
    crate::storage::files::create_private(&path)
        .map_err(failed("The database file could not be created"))?;
    let unusable = |problem: String| refuse(code::UNAVAILABLE, problem);
    let link = Link::open(&path, true, max_bytes)
        .map_err(|error| unusable(format!("the database cannot be opened: {error}")))?;
    let ready = schema::is_ready(&link.connection).map_err(unusable)?;
    let prepare = || -> rusqlite::Result<()> {
        link.connection.pragma_update(None, "journal_mode", "WAL")?;
        link.connection.pragma_update(None, "synchronous", "FULL")?;
        link.limit_pages(0)?;
        if ready {
            Ok(())
        } else {
            schema::create(&link.connection)
        }
    };
    prepare().map_err(|error| unusable(format!("the database cannot be prepared: {error}")))?;
    Ok(link)
}

pub fn file(folder: &Path) -> PathBuf {
    folder.join(FILE)
}

impl Database {
    /// Start the threads. Blocking.
    pub fn start(folder: &Path, writer: Link) -> Result<Self> {
        let failed_start = "The database threads could not be started";
        let (read, jobs) = mpsc::channel::<Job>();
        let jobs = Arc::new(Mutex::new(jobs));
        let mut workers = Vec::new();
        for _ in 0..READERS {
            let link = Link::open(&file(folder), false, writer.max_bytes)
                .map_err(failed("The database could not be opened for reading"))?;
            let jobs = Arc::clone(&jobs);
            let next = move || {
                jobs.lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .recv()
                    .ok()
            };
            workers.push(Worker::start("app-db-read", link, next).map_err(failed(failed_start))?);
        }
        let (write, jobs) = mpsc::channel::<Job>();
        workers.push(
            Worker::start("app-db-write", writer, move || jobs.recv().ok())
                .map_err(failed(failed_start))?,
        );
        Ok(Self {
            write: Queue::new(write),
            read: Queue::new(read),
            workers: Mutex::new(workers),
        })
    }

    /// Finish what was asked for and close the file. Blocking.
    pub fn close(&self) -> bool {
        let mut clean = true;
        let workers = std::mem::take(&mut *lock(&self.workers));
        self.read.close();
        for (left, worker) in (0..workers.len()).rev().zip(workers) {
            if left == 0 {
                self.write.close();
            }
            if worker.0.join().is_err() {
                clean = false;
                log::error!("A database thread of the application failed");
            }
        }
        clean
    }

    pub async fn read<T: Send + 'static>(
        &self,
        cancel: &CancellationToken,
        work: impl FnOnce(&mut Link) -> Result<T> + Send + 'static,
    ) -> Result<T> {
        run(&self.read, cancel, work).await
    }

    pub async fn write<T: Send + 'static>(
        &self,
        cancel: &CancellationToken,
        work: impl FnOnce(&mut Link) -> Result<T> + Send + 'static,
    ) -> Result<T> {
        run(&self.write, cancel, work).await
    }

    /// Wait for the writer and keep it until the transaction ends.
    pub async fn begin(&self, cancel: &CancellationToken) -> Result<Transaction> {
        let (answer, answered) = oneshot::channel();
        let started = Started::new(cancel);
        let mark = started.clone();
        let job: Job = Box::new(move |link| {
            let begun = mark.begin().and_then(|()| {
                link.watched.set(Some(mark.cancel.clone()));
                let result = link.connection.execute_batch("BEGIN IMMEDIATE");
                let result = result.map_err(|error| link.explain(&error));
                link.watched.set(None);
                result
            });
            if let Err(error) = begun {
                drop(answer.send(Err(error)));
                return;
            }
            let (commands, jobs) = mpsc::channel::<Job>();
            // If the caller has left, this drops the sender and ends the loop.
            drop(answer.send(Ok(Transaction {
                commands: Queue::new(commands),
            })));
            while let Ok(job) = jobs.recv() {
                job(link);
                // Committed, or rolled back by SQLite after an error.
                if link.connection.is_autocommit() {
                    break;
                }
            }
            link.roll_back();
        });
        self.write.send(job)?;
        started.wait(answered).await
    }
}

/// Dropping it rolls back everything.
pub struct Transaction {
    commands: Queue,
}

impl Transaction {
    pub async fn run<T: Send + 'static>(
        &self,
        cancel: &CancellationToken,
        work: impl FnOnce(&mut Link) -> Result<T> + Send + 'static,
    ) -> Result<T> {
        run(&self.commands, cancel, work).await.map_err(|error| {
            if error.code == code::UNAVAILABLE {
                refuse(CONFLICT, "the transaction was rolled back after an error")
            } else {
                error
            }
        })
    }

    /// `kept` runs right after the commit, before anybody learns of it.
    pub async fn commit(
        self,
        cancel: &CancellationToken,
        kept: impl FnOnce() + Send + 'static,
    ) -> Result<()> {
        self.run(cancel, move |link| {
            link.connection
                .execute_batch("COMMIT")
                .map_err(|error| link.explain(&error))?;
            kept();
            Ok(())
        })
        .await
    }
}

/// Tells a job that waits in a queue from one that runs.
#[derive(Clone)]
struct Started {
    flag: Arc<AtomicBool>,
    cancel: CancellationToken,
}

impl Started {
    fn new(cancel: &CancellationToken) -> Self {
        Self {
            flag: Arc::default(),
            cancel: cancel.clone(),
        }
    }

    /// Called by the thread. Afterwards the caller waits for the answer.
    fn begin(&self) -> Result<()> {
        self.flag.store(true, Ordering::SeqCst);
        if self.cancel.is_cancelled() {
            Err(cancelled())
        } else {
            Ok(())
        }
    }

    async fn wait<T>(&self, mut answered: oneshot::Receiver<Result<T>>) -> Result<T> {
        let answer = tokio::select! {
            biased;
            answer = &mut answered => answer,
            () = self.cancel.cancelled() => {
                if !self.flag.load(Ordering::SeqCst) {
                    // The thread will see the cancellation and skip it.
                    return Err(cancelled());
                }
                answered.await
            }
        };
        answer.map_err(|_ended| ended())?
    }
}

fn cancelled() -> CallError {
    refuse(code::CANCELLED, "the call was cancelled")
}

fn ended() -> CallError {
    CallError::retryable(code::UNAVAILABLE, "the database is closed")
}

async fn run<T: Send + 'static>(
    queue: &Queue,
    cancel: &CancellationToken,
    work: impl FnOnce(&mut Link) -> Result<T> + Send + 'static,
) -> Result<T> {
    let (answer, answered) = oneshot::channel();
    let started = Started::new(cancel);
    let mark = started.clone();
    let job: Job = Box::new(move |link| {
        let result = mark.begin().and_then(|()| {
            link.watched.set(Some(mark.cancel.clone()));
            let result = work(link);
            link.watched.set(None);
            result
        });
        drop(answer.send(result));
    });
    queue.send(job)?;
    started.wait(answered).await
}

#[cfg(test)]
#[path = "../../../tests/unit/app/database.rs"]
mod tests;
