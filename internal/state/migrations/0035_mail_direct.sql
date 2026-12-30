-- Connections each vhost user opened straight to outside mail servers, per UTC day, from the
-- firewall's counters.
CREATE TABLE mail_direct (
    uid         INTEGER NOT NULL,
    day         TEXT NOT NULL,
    port        INTEGER NOT NULL,
    connections INTEGER NOT NULL,
    PRIMARY KEY (uid, day, port)
) WITHOUT ROWID;
-- What each counter read last. Counters start again from zero whenever the rules are loaded.
CREATE TABLE mail_direct_seen (
    uid     INTEGER NOT NULL,
    port    INTEGER NOT NULL,
    counter INTEGER NOT NULL,
    PRIMARY KEY (uid, port)
) WITHOUT ROWID;
