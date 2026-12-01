-- The phpMyAdmin site, one row. php_version references php_versions, so the version the site
-- runs on cannot be removed while it is recorded. current_php, previous_php and latest_php are
-- the PHP versions each release supports, as its maintainers publish them.
CREATE TABLE phpmyadmin (
    id           INTEGER PRIMARY KEY CHECK (id = 1),
    enabled      INTEGER NOT NULL DEFAULT 0 CHECK (enabled IN (0, 1)),
    hostname     TEXT NOT NULL DEFAULT '',
    panel_host   TEXT NOT NULL DEFAULT '',
    php_version  TEXT REFERENCES php_versions (version),
    current      TEXT NOT NULL DEFAULT '',
    current_php  TEXT NOT NULL DEFAULT '',
    previous     TEXT NOT NULL DEFAULT '',
    previous_php TEXT NOT NULL DEFAULT '',
    latest       TEXT NOT NULL DEFAULT '',
    latest_php   TEXT NOT NULL DEFAULT '',
    newer_major  TEXT NOT NULL DEFAULT '',
    checked_at   TEXT NOT NULL DEFAULT '',
    notified     TEXT NOT NULL DEFAULT ''
);
INSERT INTO phpmyadmin (id) VALUES (1);

-- A name serves either a vhost or phpMyAdmin; SetPMASite checks the other direction.
CREATE TRIGGER domains_not_phpmyadmin BEFORE INSERT ON domains
WHEN NEW.name = (SELECT hostname FROM phpmyadmin WHERE id = 1)
BEGIN
    SELECT RAISE(ABORT, 'domain is used by phpMyAdmin');
END;
