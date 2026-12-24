//! What is wrong with a package, one entry for each cause.

use std::{borrow::Cow, fmt};

use serde::{Deserialize, Serialize};

/// One thing the author or operator has to change.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Problem {
    /// Stable identifier of the kind of problem.
    pub code: Cow<'static, str>,
    /// The file or manifest key it concerns.
    pub at: String,
    pub message: String,
    /// What to do about it, when that is not obvious from the message.
    pub fix: Option<String>,
}

impl fmt::Display for Problem {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {} [{}]", self.at, self.message, self.code)?;
        self.fix
            .as_ref()
            .map_or(Ok(()), |fix| write!(f, "\n    {fix}"))
    }
}

/// Every problem found in one pass.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Problems(Vec<Problem>);

impl Problems {
    #[must_use]
    pub const fn new() -> Self {
        Self(Vec::new())
    }

    /// A list with one entry.
    pub fn one(code: &'static str, at: impl Into<String>, message: impl Into<String>) -> Self {
        let mut problems = Self::new();
        problems.push(code, at, message);
        problems
    }

    pub fn push(&mut self, code: &'static str, at: impl Into<String>, message: impl Into<String>) {
        self.0.push(Problem {
            code: Cow::Borrowed(code),
            at: at.into(),
            message: message.into(),
            fix: None,
        });
    }

    pub fn push_with_fix(
        &mut self,
        code: &'static str,
        at: impl Into<String>,
        message: impl Into<String>,
        fix: impl Into<String>,
    ) {
        self.push(code, at, message);
        if let Some(last) = self.0.last_mut() {
            last.fix = Some(fix.into());
        }
    }

    pub fn append(&mut self, mut other: Self) {
        self.0.append(&mut other.0);
    }

    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    pub fn iter(&self) -> std::slice::Iter<'_, Problem> {
        self.0.iter()
    }

    /// `value`, unless something was reported.
    ///
    /// # Errors
    /// Returns the collected problems, if any.
    pub fn into_result<T>(self, value: T) -> Result<T, Self> {
        if self.is_empty() {
            Ok(value)
        } else {
            Err(self)
        }
    }
}

impl<'a> IntoIterator for &'a Problems {
    type Item = &'a Problem;
    type IntoIter = std::slice::Iter<'a, Problem>;

    fn into_iter(self) -> Self::IntoIter {
        self.iter()
    }
}

impl fmt::Display for Problems {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for (index, problem) in self.0.iter().enumerate() {
            if index > 0 {
                f.write_str("\n")?;
            }
            write!(f, "{problem}")?;
        }
        Ok(())
    }
}

impl std::error::Error for Problems {}

/// Why a package operation failed.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The content breaks a rule.
    #[error(transparent)]
    Invalid(#[from] Problems),
    #[error(transparent)]
    Io(#[from] std::io::Error),
}
