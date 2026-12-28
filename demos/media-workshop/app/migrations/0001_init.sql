CREATE TABLE accounts (
    id INTEGER PRIMARY KEY,
    name TEXT NOT NULL UNIQUE COLLATE NOCASE,
    password TEXT NOT NULL
) STRICT;

-- Reserve the input before asking RustHost to keep it for a job. A reservation
-- becomes visible to its owner only when the job ID has been recorded.
CREATE TABLE conversions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    owner INTEGER NOT NULL REFERENCES accounts (id),
    kind TEXT NOT NULL CHECK (kind IN ('image', 'video')),
    name TEXT NOT NULL,
    bytes INTEGER NOT NULL CHECK (bytes > 0),
    created TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    source TEXT UNIQUE,
    job TEXT UNIQUE,
    outcome TEXT CHECK (outcome IN ('succeeded', 'failed', 'cancelled')),
    message TEXT,
    output TEXT UNIQUE,
    details TEXT,
    CHECK ((outcome IS NULL) = (source IS NOT NULL)),
    CHECK ((outcome IS 'succeeded') = (output IS NOT NULL)),
    CHECK ((output IS NULL) = (details IS NULL))
) STRICT;

CREATE INDEX by_owner ON conversions (owner, id);
CREATE INDEX unfinished ON conversions (id) WHERE outcome IS NULL;

-- File deletion and database changes are separate host calls. A job here
-- means completion beat registration. Give its request time to claim it.
CREATE TABLE retired_files (
    file TEXT PRIMARY KEY,
    job TEXT,
    added TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
) STRICT;

CREATE TRIGGER retire_source AFTER UPDATE OF source ON conversions
WHEN NEW.source IS NULL AND OLD.source IS NOT NULL
BEGIN
    INSERT INTO retired_files (file) VALUES (OLD.source);
END;
