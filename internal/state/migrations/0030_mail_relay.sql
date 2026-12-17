-- The SMTP relay Paddock sends mail through; an empty host means none. Only the agent reads
-- the password, and only to log in to the relay. tls is starttls or tls: no plain-text relay.
CREATE TABLE mail_relay (
    id       INTEGER PRIMARY KEY CHECK (id = 1),
    host     TEXT NOT NULL DEFAULT '',
    port     INTEGER NOT NULL DEFAULT 587,
    tls      TEXT NOT NULL DEFAULT 'starttls' CHECK (tls IN ('starttls', 'tls')),
    username TEXT NOT NULL DEFAULT '',
    password TEXT NOT NULL DEFAULT '',
    sender   TEXT NOT NULL DEFAULT ''
);
INSERT INTO mail_relay (id) VALUES (1);
