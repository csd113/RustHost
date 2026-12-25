//! Reads one TOML table key by key, so that every mistake is reported at once.

use std::{collections::BTreeSet, str::FromStr};

use toml::{Table, Value};

use crate::problem::Problems;

pub(super) struct Fields<'a> {
    table: &'a Table,
    at: String,
    known: BTreeSet<&'static str>,
}

impl<'a> Fields<'a> {
    pub(super) const fn new(table: &'a Table, at: String) -> Self {
        Self {
            table,
            at,
            known: BTreeSet::new(),
        }
    }

    pub(super) fn place(&self, key: &str) -> String {
        if self.at.is_empty() {
            key.to_owned()
        } else {
            format!("{}.{key}", self.at)
        }
    }

    pub(super) fn get(&mut self, key: &'static str) -> Option<&'a Value> {
        self.known.insert(key);
        self.table.get(key)
    }

    fn typed<T>(
        &mut self,
        key: &'static str,
        form: &str,
        problems: &mut Problems,
        read: impl FnOnce(&'a Value) -> Option<T>,
    ) -> Option<T> {
        let value = self.get(key)?;
        let typed = read(value);
        if typed.is_none() {
            problems.push("manifest-type", self.place(key), format!("must be {form}"));
        }
        typed
    }

    pub(super) fn missing(&self, key: &str, form: &str, problems: &mut Problems) {
        problems.push(
            "manifest-missing",
            self.place(key),
            format!("is required; use {form}"),
        );
    }

    /// Optional text. Empty text and control characters are refused.
    pub(super) fn text(&mut self, key: &'static str, problems: &mut Problems) -> Option<String> {
        self.typed(key, "text on one line", problems, |value| {
            value
                .as_str()
                .filter(|text| !text.trim().is_empty() && !text.contains(char::is_control))
                .map(str::to_owned)
        })
    }

    pub(super) fn required_text(&mut self, key: &'static str, problems: &mut Problems) -> String {
        if self.table.contains_key(key) {
            return self.text(key, problems).unwrap_or_default();
        }
        self.known.insert(key);
        self.missing(key, "text on one line", problems);
        String::new()
    }

    /// Text that must parse as `T`.
    pub(super) fn parsed<T: FromStr>(
        &mut self,
        key: &'static str,
        problems: &mut Problems,
    ) -> Option<T>
    where
        T::Err: std::fmt::Display,
    {
        let text = self.text(key, problems)?;
        text.parse()
            .map_err(|error: T::Err| {
                problems.push("manifest-value", self.place(key), error.to_string());
            })
            .ok()
    }

    pub(super) fn required_parsed<T: FromStr>(
        &mut self,
        key: &'static str,
        form: &str,
        problems: &mut Problems,
    ) -> Option<T>
    where
        T::Err: std::fmt::Display,
    {
        if !self.table.contains_key(key) {
            self.known.insert(key);
            self.missing(key, form, problems);
            return None;
        }
        self.parsed(key, problems)
    }

    pub(super) fn required_bool(&mut self, key: &'static str, problems: &mut Problems) -> bool {
        if !self.table.contains_key(key) {
            self.missing(key, "true or false", problems);
        }
        self.typed(key, "true or false", problems, Value::as_bool)
            .unwrap_or_default()
    }

    /// Optional `true` or `false`; absent means `false`.
    pub(super) fn flag(&mut self, key: &'static str, problems: &mut Problems) -> bool {
        self.typed(key, "true or false", problems, Value::as_bool)
            .unwrap_or_default()
    }

    pub(super) fn count(
        &mut self,
        key: &'static str,
        default: u32,
        problems: &mut Problems,
    ) -> u32 {
        self.typed(key, "a whole number, zero or more", problems, |value| {
            value
                .as_integer()
                .and_then(|count| u32::try_from(count).ok())
        })
        .unwrap_or(default)
    }

    /// A list whose items are all converted by `read`; absent means empty.
    pub(super) fn list<T>(
        &mut self,
        key: &'static str,
        form: &str,
        problems: &mut Problems,
        read: impl Fn(&'a Value) -> Option<T>,
    ) -> Vec<T> {
        self.typed(key, form, problems, |value| {
            value.as_array()?.iter().map(read).collect()
        })
        .unwrap_or_default()
    }

    pub(super) fn table(&mut self, key: &'static str, problems: &mut Problems) -> Option<Self> {
        let place = self.place(key);
        self.typed(key, "a table", problems, Value::as_table)
            .map(|table| Self::new(table, place))
    }

    /// The entries of `[[key]]`.
    pub(super) fn tables(&mut self, key: &'static str, problems: &mut Problems) -> Vec<Self> {
        let place = self.place(key);
        self.list(key, "a list of tables", problems, Value::as_table)
            .into_iter()
            .enumerate()
            .map(|(index, table)| Self::new(table, format!("{place}[{}]", index.saturating_add(1))))
            .collect()
    }

    /// Report every key that nothing asked for.
    pub(super) fn finish(self, problems: &mut Problems) {
        for key in self.table.keys() {
            if !self.known.contains(key.as_str()) {
                let known: Vec<&str> = self.known.iter().copied().collect();
                problems.push_with_fix(
                    "manifest-unknown-key",
                    self.place(key),
                    "is not a known key",
                    format!("Known keys here: {}", known.join(", ")),
                );
            }
        }
    }
}
