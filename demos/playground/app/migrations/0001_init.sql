CREATE TABLE runs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    owner TEXT NOT NULL,
    operation TEXT NOT NULL,
    source TEXT UNIQUE,
    job TEXT UNIQUE,
    stress INTEGER NOT NULL,
    created TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    finished TEXT
) STRICT;

CREATE TABLE retired (
    file TEXT PRIMARY KEY,
    due TEXT NOT NULL
) STRICT;

CREATE INDEX retirement ON retired(due);
