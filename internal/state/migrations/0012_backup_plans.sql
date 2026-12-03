-- Backup plans (§17.3). scope picks the vhosts: all of them, those of the owners in
-- backup_plan_targets, or the vhosts named there. server adds the server backup (§17.4), which
-- a plan may hold alone. queued_at is the due time the scheduler last ran the plan for. No plan
-- exists until an admin adds one.
CREATE TABLE backup_plans (
    id         INTEGER PRIMARY KEY,
    name       TEXT NOT NULL UNIQUE,
    scope      TEXT NOT NULL CHECK (scope IN ('all', 'owners', 'vhosts')),
    schedule   TEXT NOT NULL,
    keep       INTEGER NOT NULL CHECK (keep BETWEEN 1 AND 366),
    files      INTEGER NOT NULL CHECK (files IN (0, 1)),
    databases  INTEGER NOT NULL CHECK (databases IN (0, 1)),
    server     INTEGER NOT NULL DEFAULT 0 CHECK (server IN (0, 1)),
    enabled    INTEGER NOT NULL CHECK (enabled IN (0, 1)),
    queued_at  TEXT NOT NULL,
    CHECK (files = 1 OR databases = 1 OR server = 1)
);

-- An owner ID or vhost number a plan of scope owners or vhosts covers. Neither has a foreign
-- key: a removed owner or vhost drops out of the plan, which then covers what remains.
CREATE TABLE backup_plan_targets (
    plan_id INTEGER NOT NULL REFERENCES backup_plans (id) ON DELETE CASCADE,
    target  INTEGER NOT NULL,
    PRIMARY KEY (plan_id, target)
);
