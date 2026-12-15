-- Extra addresses MariaDB listens on besides 127.0.0.1, each open in the firewall to its own
-- source networks only. A disabled address stays saved but is neither listened on nor open.
CREATE TABLE db_listen (
    address  TEXT PRIMARY KEY,
    networks TEXT NOT NULL CHECK (networks <> ''),
    disabled INTEGER NOT NULL DEFAULT 0 CHECK (disabled IN (0, 1))
);
