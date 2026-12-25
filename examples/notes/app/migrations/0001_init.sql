CREATE TABLE accounts (
    id INTEGER PRIMARY KEY,
    name TEXT NOT NULL UNIQUE COLLATE NOCASE,
    password TEXT NOT NULL
) STRICT;

CREATE TABLE notes (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    owner INTEGER NOT NULL REFERENCES accounts (id) ON DELETE CASCADE,
    text TEXT NOT NULL,
    file TEXT,
    file_name TEXT,
    job TEXT UNIQUE,
    copy_result TEXT
) STRICT;

CREATE INDEX notes_by_owner ON notes (owner, id);

CREATE TABLE counts (
    id INTEGER PRIMARY KEY,
    notes INTEGER NOT NULL
) STRICT;
