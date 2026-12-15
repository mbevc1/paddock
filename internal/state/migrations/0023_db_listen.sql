-- Extra addresses MariaDB listens on besides 127.0.0.1, each open in the firewall to its own
-- source networks only.
CREATE TABLE db_listen (
    address  TEXT PRIMARY KEY,
    networks TEXT NOT NULL CHECK (networks <> '')
);
