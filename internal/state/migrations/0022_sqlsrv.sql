-- SQL Server support for PHP, off until an admin accepts Microsoft's ODBC driver license.
CREATE TABLE sqlsrv (
    id          INTEGER PRIMARY KEY CHECK (id = 1),
    enabled     INTEGER NOT NULL DEFAULT 0 CHECK (enabled IN (0, 1)),
    accepted_by INTEGER NOT NULL DEFAULT 0,
    accepted_at TEXT NOT NULL DEFAULT ''
);
INSERT INTO sqlsrv (id) VALUES (1);

-- Whether the version has Remi's sqlsrv package installed; a version Remi has none for stays 0.
ALTER TABLE php_versions ADD COLUMN sqlsrv INTEGER NOT NULL DEFAULT 0 CHECK (sqlsrv IN (0, 1));
