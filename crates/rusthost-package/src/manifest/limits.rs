//! The budgets a plugin suggests and an operator can change.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use toml::Value;

use super::fields::Fields;
use crate::{
    problem::Problems,
    units::{format_duration_ms, format_size, parse_duration_ms, parse_size},
};

/// The only keys `[limits]` accepts, in a manifest and in `settings.toml`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LimitKey {
    MaxConcurrentJobs,
    MaxConcurrentRequests,
    WorkerThreads,
    JobTimeout,
    RequestTimeout,
    MaxJobOutput,
}

/// How the amount of a limit is written.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Unit {
    Count,
    Milliseconds,
    Bytes,
}

impl LimitKey {
    pub const ALL: [Self; 6] = [
        Self::MaxConcurrentJobs,
        Self::MaxConcurrentRequests,
        Self::WorkerThreads,
        Self::JobTimeout,
        Self::RequestTimeout,
        Self::MaxJobOutput,
    ];

    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::MaxConcurrentJobs => "max_concurrent_jobs",
            Self::MaxConcurrentRequests => "max_concurrent_requests",
            Self::WorkerThreads => "worker_threads",
            Self::JobTimeout => "job_timeout",
            Self::RequestTimeout => "request_timeout",
            Self::MaxJobOutput => "max_job_output",
        }
    }

    #[must_use]
    pub const fn description(self) -> &'static str {
        match self {
            Self::MaxConcurrentJobs => "Jobs this plugin may run at the same time",
            Self::MaxConcurrentRequests => "Immediate requests it may answer at the same time",
            Self::WorkerThreads => "Threads one job may use; the plugin must obey",
            Self::JobTimeout => "A job is cancelled after this time",
            Self::RequestTimeout => "An immediate request is cancelled after this time",
            Self::MaxJobOutput => "Largest total size of the files one job writes",
        }
    }

    #[must_use]
    pub fn from_name(name: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|key| key.name() == name)
    }

    #[must_use]
    pub const fn unit(self) -> Unit {
        match self {
            Self::MaxConcurrentJobs | Self::MaxConcurrentRequests | Self::WorkerThreads => {
                Unit::Count
            }
            Self::JobTimeout | Self::RequestTimeout => Unit::Milliseconds,
            Self::MaxJobOutput => Unit::Bytes,
        }
    }

    /// Provisional value when the manifest does not set one.
    const fn host_default(self) -> u64 {
        match self {
            Self::MaxConcurrentJobs | Self::WorkerThreads => 1,
            Self::MaxConcurrentRequests => 2,
            Self::JobTimeout => 10 * 60 * 1_000,
            Self::RequestTimeout => 10 * 1_000,
            Self::MaxJobOutput => 4 * 1024 * 1024 * 1024,
        }
    }
}

impl Unit {
    /// Read a value as it is written in TOML.
    ///
    /// # Errors
    /// Names the accepted form.
    pub fn read(self, value: &Value) -> Result<u64, String> {
        let amount = match self {
            Self::Count => value
                .as_integer()
                .and_then(|count| u64::try_from(count).ok())
                .ok_or_else(|| "must be a whole number".to_owned()),
            Self::Milliseconds => value
                .as_str()
                .ok_or_else(|| "must be a duration such as \"15 min\"".to_owned())
                .and_then(parse_duration_ms),
            Self::Bytes => value
                .as_str()
                .ok_or_else(|| "must be a size such as \"512 MiB\"".to_owned())
                .and_then(parse_size),
        }?;
        if amount == 0 {
            return Err("must be greater than zero".to_owned());
        }
        Ok(amount)
    }

    /// Read a value typed by an operator, for example `4` or `30 min`.
    ///
    /// # Errors
    /// Names the accepted form.
    pub fn read_text(self, text: &str) -> Result<u64, String> {
        let value = match self {
            Self::Count => Value::Integer(
                text.parse()
                    .map_err(|_not_a_number| "must be a whole number".to_owned())?,
            ),
            Self::Milliseconds | Self::Bytes => Value::String(text.to_owned()),
        };
        self.read(&value)
    }

    /// The TOML form of an amount.
    #[must_use]
    pub fn write(self, amount: u64) -> Value {
        match self {
            Self::Count => Value::Integer(i64::try_from(amount).unwrap_or(i64::MAX)),
            Self::Milliseconds => Value::String(format_duration_ms(amount)),
            Self::Bytes => Value::String(format_size(amount)),
        }
    }

    #[must_use]
    pub fn display(self, amount: u64) -> String {
        match self {
            Self::Count => amount.to_string(),
            Self::Milliseconds => format_duration_ms(amount),
            Self::Bytes => format_size(amount),
        }
    }
}

/// A default and the technical bounds, if there are any.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limit {
    pub default: u64,
    pub min: Option<u64>,
    pub max: Option<u64>,
}

impl Limit {
    const fn unbounded(key: LimitKey) -> Self {
        Self {
            default: key.host_default(),
            min: None,
            max: None,
        }
    }

    /// # Errors
    /// Names the bound that `amount` breaks.
    pub fn check(self, unit: Unit, amount: u64) -> Result<(), String> {
        if let Some(min) = self.min.filter(|min| amount < *min) {
            return Err(format!("must be at least {}", unit.display(min)));
        }
        if let Some(max) = self.max.filter(|max| amount > *max) {
            return Err(format!("must be at most {}", unit.display(max)));
        }
        Ok(())
    }
}

/// One entry for every [`LimitKey`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Limits(BTreeMap<LimitKey, Limit>);

impl Default for Limits {
    fn default() -> Self {
        Self(
            LimitKey::ALL
                .into_iter()
                .map(|key| (key, Limit::unbounded(key)))
                .collect(),
        )
    }
}

impl Limits {
    #[must_use]
    pub fn get(&self, key: LimitKey) -> Limit {
        self.0
            .get(&key)
            .copied()
            .unwrap_or_else(|| Limit::unbounded(key))
    }

    pub(super) fn read(mut fields: Fields<'_>, problems: &mut Problems) -> Self {
        let mut limits = Self::default();
        for key in LimitKey::ALL {
            let Some(mut entry) = fields.table(key.name(), problems) else {
                continue;
            };
            let mut amount = |name: &'static str| {
                let value = entry.get(name)?;
                key.unit()
                    .read(value)
                    .map_err(|error| problems.push("manifest-value", entry.place(name), error))
                    .ok()
            };
            let (default, min, max) = (amount("default"), amount("min"), amount("max"));
            let limit = Limit {
                default: default.unwrap_or_else(|| key.host_default()),
                min,
                max,
            };
            if entry.get("default").is_none() {
                entry.missing(
                    "default",
                    "the value used until the operator changes it",
                    problems,
                );
            } else if let Err(error) = limit.check(key.unit(), limit.default) {
                problems.push("manifest-value", entry.place("default"), error);
            }
            entry.finish(problems);
            limits.0.insert(key, limit);
        }
        fields.finish(problems);
        limits
    }
}
