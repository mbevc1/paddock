-- Whether a vhost's PHP reads its owner's library (§19.3).
ALTER TABLE vhosts ADD COLUMN library INTEGER NOT NULL DEFAULT 0;
