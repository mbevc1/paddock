-- Scheduled PHP scripts per vhost. AUTOINCREMENT keeps a deleted job's id, and so its unit
-- name, from being reused.
CREATE TABLE cron_jobs (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    vhost_n    INTEGER NOT NULL REFERENCES vhosts (n) ON DELETE CASCADE,
    schedule   TEXT NOT NULL,
    script     TEXT NOT NULL,
    args       TEXT NOT NULL DEFAULT '',
    enabled    INTEGER NOT NULL DEFAULT 1 CHECK (enabled IN (0, 1)),
    created_at TEXT NOT NULL
);
CREATE INDEX cron_jobs_vhost ON cron_jobs (vhost_n);
ALTER TABLE limits ADD COLUMN max_cron_jobs INTEGER NOT NULL DEFAULT 5 CHECK (max_cron_jobs >= 0);
