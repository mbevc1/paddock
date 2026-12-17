-- Whether a site may send mail through the gateway; an admin turns it on.
ALTER TABLE vhosts ADD COLUMN mail_enabled INTEGER NOT NULL DEFAULT 0 CHECK (mail_enabled IN (0, 1));
-- How many messages an owner's sites may send in an hour and in a day.
ALTER TABLE limits ADD COLUMN max_mail_per_hour INTEGER NOT NULL DEFAULT 100 CHECK (max_mail_per_hour >= 0);
ALTER TABLE limits ADD COLUMN max_mail_per_day INTEGER NOT NULL DEFAULT 500 CHECK (max_mail_per_day >= 0);
