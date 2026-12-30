CREATE TABLE accounts (
    id INTEGER PRIMARY KEY,
    name TEXT NOT NULL COLLATE NOCASE UNIQUE,
    password_hash TEXT NOT NULL
) STRICT;

-- Reserve a private row before submitting media. Publishing changes that same
-- row once. Never reuse a deleted post's URL for a different post.
CREATE TABLE posts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    owner INTEGER NOT NULL REFERENCES accounts (id),
    body TEXT NOT NULL CHECK (length(body) BETWEEN 1 AND 1000),
    created INTEGER NOT NULL DEFAULT (unixepoch()),
    state TEXT NOT NULL CHECK (state IN
        ('reserved', 'processing', 'cancelling', 'published', 'failed', 'cancelled')),
    published INTEGER,
    edited INTEGER NOT NULL DEFAULT 0 CHECK (edited IN (0, 1)),
    kind TEXT CHECK (kind IN ('image', 'video')),
    alt TEXT NOT NULL DEFAULT '' CHECK (length(alt) <= 300),
    source TEXT UNIQUE,
    job TEXT UNIQUE,
    output TEXT UNIQUE,
    details TEXT,
    message TEXT,
    CHECK ((state = 'published') = (published IS NOT NULL)),
    CHECK (state = 'published' OR edited = 0),
    CHECK (kind IS NOT NULL OR (state = 'published' AND alt = '')),
    CHECK ((state IN ('reserved', 'processing', 'cancelling')) = (source IS NOT NULL)),
    CHECK ((kind IS NOT NULL AND state <> 'reserved') = (job IS NOT NULL)),
    CHECK ((kind IS NOT NULL AND state = 'published') = (output IS NOT NULL)),
    CHECK ((output IS NULL) = (details IS NULL)),
    CHECK ((state = 'failed') = (message IS NOT NULL))
) STRICT;

CREATE INDEX timeline ON posts (published, id) WHERE state = 'published';
CREATE INDEX submissions ON posts (owner, state, id) WHERE state <> 'published';
CREATE INDEX pending ON posts (id) WHERE source IS NOT NULL;

-- All public reads start here. Keep original uploads and job IDs out of view.
CREATE VIEW feed AS
    SELECT p.id, p.owner, a.name, p.body, p.published, p.edited, p.alt, p.details
    FROM posts p JOIN accounts a ON a.id = p.owner
    WHERE p.state = 'published';

-- A non-null job parks an early result until its request can register it.
CREATE TABLE retired_files (
    file TEXT PRIMARY KEY,
    job TEXT,
    added INTEGER NOT NULL DEFAULT (unixepoch())
) STRICT;

CREATE TRIGGER release_input AFTER UPDATE OF source ON posts
WHEN OLD.source IS NOT NULL AND NEW.source IS NULL
BEGIN
    INSERT INTO retired_files (file) VALUES (OLD.source);
END;

CREATE TRIGGER release_output AFTER DELETE ON posts WHEN OLD.output IS NOT NULL
BEGIN
    INSERT INTO retired_files (file) VALUES (OLD.output);
END;
