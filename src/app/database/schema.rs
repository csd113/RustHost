//! The reserved tables of core. One baseline: a file with other ones is
//! reported and left alone.

use std::collections::BTreeSet;

use rusqlite::{Connection, OptionalExtension as _};

use super::guard::{RESERVED, is_reserved};

/// What core creates in every application's database, by name.
const TABLES: [(&str, &str); 6] = [
    (
        "_rusthost_migrations",
        "CREATE TABLE _rusthost_migrations (number INTEGER PRIMARY KEY, file TEXT NOT NULL, \
         sha256 TEXT NOT NULL) STRICT",
    ),
    (
        "_rusthost_files",
        "CREATE TABLE _rusthost_files (id TEXT PRIMARY KEY, size INTEGER NOT NULL, \
         media TEXT NOT NULL, created INTEGER NOT NULL, deleted INTEGER NOT NULL DEFAULT 0) STRICT",
    ),
    (
        "_rusthost_sessions",
        "CREATE TABLE _rusthost_sessions (token TEXT PRIMARY KEY, subject TEXT NOT NULL, \
         created INTEGER NOT NULL, used INTEGER NOT NULL) STRICT",
    ),
    (
        "_rusthost_sessions_subject",
        "CREATE INDEX _rusthost_sessions_subject ON _rusthost_sessions (subject)",
    ),
    (
        "_rusthost_jobs",
        "CREATE TABLE _rusthost_jobs (sequence INTEGER PRIMARY KEY, \
         id TEXT NOT NULL, name TEXT NOT NULL, is_task INTEGER NOT NULL, \
         scheduled INTEGER NOT NULL, args TEXT NOT NULL, inputs TEXT NOT NULL, next TEXT, \
         retry_of TEXT, state TEXT NOT NULL, result TEXT, outputs TEXT NOT NULL, error TEXT, \
         created INTEGER NOT NULL, finished INTEGER) STRICT",
    ),
    (
        "_rusthost_jobs_id",
        "CREATE UNIQUE INDEX _rusthost_jobs_id ON _rusthost_jobs (id)",
    ),
];

/// Whether the file already has exactly the tables of core.
///
/// # Errors
/// Explains why it cannot be used. The file is not changed.
pub fn is_ready(connection: &Connection) -> Result<bool, String> {
    let unreadable = |error: rusqlite::Error| format!("the database cannot be read: {error}");
    let found = reserved_names(connection).map_err(unreadable)?;
    if found.is_empty() {
        let foreign: Option<String> = connection
            .query_row("SELECT name FROM sqlite_schema LIMIT 1", (), |row| {
                row.get(0)
            })
            .optional()
            .map_err(unreadable)?;
        return if foreign.is_none() {
            Ok(false)
        } else {
            Err("the database was not created by RustHost".to_owned())
        };
    }
    for (name, expected) in TABLES {
        let sql: Option<String> = connection
            .query_row(
                "SELECT sql FROM sqlite_schema WHERE name = ?1",
                [name],
                |row| row.get(0),
            )
            .optional()
            .map_err(unreadable)?;
        if sql.as_deref() != Some(expected) {
            return Err(format!(
                "the table {name} has a layout that this RustHost does not know"
            ));
        }
    }
    check_schema(connection)?;
    Ok(true)
}

/// What `SQLite` does not ask about: whether a table was renamed to a reserved
/// name, or refers to a table of core. Such a reference would make deletions of
/// core fail, or run triggers of the application as a part of them.
///
/// # Errors
/// Names the first one.
pub fn check_schema(connection: &Connection) -> Result<(), String> {
    let found = reserved_names(connection).map_err(|error| error.to_string())?;
    let extra = found
        .iter()
        .find(|name| !TABLES.iter().any(|(known, _)| known == name));
    if let Some(name) = extra {
        return Err(format!("the name {name} is reserved for RustHost"));
    }
    let parents = || -> rusqlite::Result<Vec<String>> {
        connection
            .prepare(
                "SELECT parent.\"table\" FROM sqlite_schema AS child, \
                 pragma_foreign_key_list(child.name) AS parent WHERE child.type = 'table'",
            )?
            .query_map((), |row| row.get(0))?
            .collect()
    };
    let parents = parents().map_err(|error| error.to_string())?;
    parents
        .iter()
        .find(|name| is_reserved(name))
        .map_or(Ok(()), |name| {
            Err(format!(
                "a table refers to {name}, which belongs to RustHost"
            ))
        })
}

fn reserved_names(connection: &Connection) -> rusqlite::Result<BTreeSet<String>> {
    // Compared as text: "_" is a wildcard of LIKE.
    let mut statement = connection
        .prepare("SELECT name FROM sqlite_schema WHERE lower(substr(name, 1, ?1)) = ?2")?;
    let length = i64::try_from(RESERVED.len()).unwrap_or(i64::MAX);
    let names = statement.query_map((length, RESERVED), |row| row.get(0))?;
    names.collect()
}

pub fn create(connection: &Connection) -> rusqlite::Result<()> {
    connection.execute_batch("BEGIN IMMEDIATE")?;
    for (_, sql) in TABLES {
        connection.execute(sql, ())?;
    }
    connection.execute_batch("COMMIT")
}
