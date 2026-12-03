-- Where backups go and the share of that filesystem they must leave free (§17.2); one row.
CREATE TABLE backup_settings (
    id        INTEGER PRIMARY KEY CHECK (id = 1),
    location  TEXT NOT NULL,
    floor_pct INTEGER NOT NULL CHECK (floor_pct BETWEEN 0 AND 90)
);
INSERT INTO backup_settings (id, location, floor_pct) VALUES (1, '/var/backups/paddock', 15);

-- One row per backup run. vhost_n is NULL for the server backup and plan_id for a run by hand;
-- neither has a foreign key, since backups outlive the vhosts and plans they came from.
CREATE TABLE backups (
    id          INTEGER PRIMARY KEY,
    vhost_n     INTEGER,
    plan_id     INTEGER,
    location    TEXT NOT NULL,
    folder      TEXT NOT NULL,
    started_at  TEXT NOT NULL,
    finished_at TEXT,
    result      TEXT NOT NULL CHECK (result IN ('running', 'ok', 'failed')),
    error       TEXT NOT NULL DEFAULT '',
    files       INTEGER NOT NULL DEFAULT 0,
    linked      INTEGER NOT NULL DEFAULT 0,
    bytes       INTEGER NOT NULL DEFAULT 0,
    UNIQUE (location, folder)
);
CREATE INDEX backups_vhost ON backups (vhost_n, started_at);
