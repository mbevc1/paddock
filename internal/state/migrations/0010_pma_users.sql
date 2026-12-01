-- Temporary MariaDB accounts phpMyAdmin signs in with, one per sign-in, each with grants on one
-- vhost's databases. There is no foreign key: an account outlives a deleted vhost until the
-- agent drops it at expires_at.
CREATE TABLE pma_users (
    name       TEXT PRIMARY KEY,
    vhost_n    INTEGER NOT NULL,
    expires_at TEXT NOT NULL
);
CREATE INDEX pma_users_vhost ON pma_users (vhost_n);
