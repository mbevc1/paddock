-- Whether a redirect vhost has its private file space: a Linux user, a private/ folder and an
-- SFTP jail, but nothing served (§20).
ALTER TABLE vhosts ADD COLUMN storage INTEGER NOT NULL DEFAULT 0 CHECK (storage IN (0, 1));
