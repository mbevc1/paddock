-- Connections to port 25 the firewall refused to a vhost or owner account user, read from the
-- kernel log. at_us is microseconds since the epoch, as the journal records them; a line read
-- twice is stored once.
CREATE TABLE mail_blocked (
    id      INTEGER PRIMARY KEY,
    uid     INTEGER NOT NULL,
    at_us   INTEGER NOT NULL,
    address TEXT NOT NULL,
    port    INTEGER NOT NULL
);
CREATE UNIQUE INDEX mail_blocked_line ON mail_blocked (uid, at_us, address, port);
