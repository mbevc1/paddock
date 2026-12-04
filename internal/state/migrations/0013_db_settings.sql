-- MariaDB settings an admin chose (§18.3), as the literal SET GLOBAL and the option file take.
-- A setting without a row keeps MariaDB's own value.
CREATE TABLE db_settings (
    name  TEXT PRIMARY KEY,
    value TEXT NOT NULL
);
