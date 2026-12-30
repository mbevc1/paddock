-- Set when an admin blocks a site's own connections to outside mail services.
ALTER TABLE vhosts ADD COLUMN direct_mail_blocked INTEGER NOT NULL DEFAULT 0 CHECK (direct_mail_blocked IN (0, 1));
