-- Certificates mod_md last failed to obtain, by managed domain name, with the expiry of the
-- certificate the domain had then (NULL for none). mod_md forgets a failure when the front
-- Apache restarts; the agent keeps it here until a renewed certificate replaces that one.
CREATE TABLE cert_failures (
    name      TEXT PRIMARY KEY,
    error     TEXT NOT NULL,
    not_after TEXT
);
