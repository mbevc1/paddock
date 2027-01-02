-- App vhosts (§21) run a program of their own instead of PHP. A new kind needs new CHECKs, which
-- SQLite allows only by rebuilding the table. The migration runs with foreign keys off, so
-- dropping the old table leaves the rows that reference it in place.
CREATE TABLE vhosts_new (
    n                   INTEGER PRIMARY KEY AUTOINCREMENT CHECK (n BETWEEN 1 AND 65535),
    id                  TEXT NOT NULL UNIQUE,
    owner_id            INTEGER NOT NULL REFERENCES owners (id),
    uid                 INTEGER NOT NULL UNIQUE,
    php_version         TEXT REFERENCES php_versions (version),
    status              TEXT NOT NULL CHECK (status IN ('creating', 'active', 'suspended', 'deleting', 'failed')),
    created_at          TEXT NOT NULL,
    php_memory_mb       INTEGER NOT NULL DEFAULT 128 CHECK (php_memory_mb > 0),
    php_upload_mb       INTEGER NOT NULL DEFAULT 2 CHECK (php_upload_mb > 0),
    php_exec_s          INTEGER NOT NULL DEFAULT 30 CHECK (php_exec_s > 0),
    suspended_by        TEXT CHECK (suspended_by IN ('admin', 'owner')),
    library             INTEGER NOT NULL DEFAULT 0,
    kind                TEXT NOT NULL DEFAULT 'site' CHECK (kind IN ('site', 'redirect', 'app')),
    redirect_url        TEXT,
    redirect_code       INTEGER CHECK (redirect_code IN (301, 302)),
    redirect_keep_path  INTEGER NOT NULL DEFAULT 0 CHECK (redirect_keep_path IN (0, 1)),
    allow_http          INTEGER NOT NULL DEFAULT 0,
    storage             INTEGER NOT NULL DEFAULT 0 CHECK (storage IN (0, 1)),
    temp_name           TEXT,
    mail_enabled        INTEGER NOT NULL DEFAULT 0 CHECK (mail_enabled IN (0, 1)),
    direct_mail_blocked INTEGER NOT NULL DEFAULT 0 CHECK (direct_mail_blocked IN (0, 1)),
    CHECK (kind = 'site' AND php_version IS NOT NULL AND redirect_url IS NULL AND redirect_code IS NULL
        OR kind = 'redirect' AND php_version IS NULL AND redirect_url IS NOT NULL AND redirect_code IS NOT NULL
            AND library = 0
        OR kind = 'app' AND php_version IS NULL AND redirect_url IS NULL AND redirect_code IS NULL
            AND library = 0 AND storage = 0 AND mail_enabled = 0)
);
INSERT INTO vhosts_new (n, id, owner_id, uid, php_version, status, created_at, php_memory_mb, php_upload_mb,
    php_exec_s, suspended_by, library, kind, redirect_url, redirect_code, redirect_keep_path, allow_http, storage,
    temp_name, mail_enabled, direct_mail_blocked)
SELECT n, id, owner_id, uid, php_version, status, created_at, php_memory_mb, php_upload_mb,
    php_exec_s, suspended_by, library, kind, redirect_url, redirect_code, redirect_keep_path, allow_http, storage,
    temp_name, mail_enabled, direct_mail_blocked FROM vhosts;
-- Keep the sequence of deleted vhosts' numbers, so none is reused.
DELETE FROM sqlite_sequence WHERE name = 'vhosts_new';
INSERT INTO sqlite_sequence (name, seq) SELECT 'vhosts_new', seq FROM sqlite_sequence WHERE name = 'vhosts';
DROP TABLE vhosts;
ALTER TABLE vhosts_new RENAME TO vhosts;
CREATE INDEX vhosts_owner ON vhosts (owner_id);
CREATE UNIQUE INDEX vhosts_temp_name ON vhosts (temp_name) WHERE temp_name IS NOT NULL;

CREATE TABLE vhost_apps (
    vhost_n  INTEGER PRIMARY KEY REFERENCES vhosts (n) ON DELETE CASCADE,
    program  TEXT NOT NULL,
    port     INTEGER NOT NULL UNIQUE CHECK (port BETWEEN 1024 AND 32767),
    args     TEXT NOT NULL DEFAULT '[]',
    env      TEXT NOT NULL DEFAULT '{}',
    networks TEXT NOT NULL DEFAULT '[]',
    -- Whether the program has been started once, and so starts at boot.
    started  INTEGER NOT NULL DEFAULT 0 CHECK (started IN (0, 1))
);
