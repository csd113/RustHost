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
    file_name TEXT
) STRICT;

CREATE INDEX notes_by_owner ON notes (owner, id);

-- Each run, including a retry, has its own result. The host only keeps
-- recent job records. No file ID or job ID needs to reach the browser.
CREATE TABLE copies (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    note INTEGER NOT NULL REFERENCES notes (id) ON DELETE CASCADE,
    job TEXT NOT NULL UNIQUE,
    started TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    outcome TEXT CHECK (outcome IN ('succeeded', 'cancelled', 'failed')),
    file TEXT UNIQUE,
    CHECK ((outcome IS 'succeeded') = (file IS NOT NULL))
) STRICT;

CREATE INDEX copies_by_note ON copies (note, id);

-- File deletion is a separate host call. Commit the work to do with the
-- deletion of the note, including any results removed by the cascade.
CREATE TABLE retired_files (file TEXT PRIMARY KEY) STRICT;

CREATE TRIGGER retire_original AFTER DELETE ON notes WHEN OLD.file IS NOT NULL
BEGIN
    INSERT INTO retired_files VALUES (OLD.file);
END;

CREATE TRIGGER retire_copy AFTER DELETE ON copies WHEN OLD.file IS NOT NULL
BEGIN
    INSERT INTO retired_files VALUES (OLD.file);
END;

CREATE TABLE counts (
    id INTEGER PRIMARY KEY,
    notes INTEGER NOT NULL
) STRICT;
