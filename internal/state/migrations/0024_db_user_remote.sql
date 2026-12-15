-- Whether an admin let the extra DB user sign in from the listen addresses' networks.
ALTER TABLE db_users ADD COLUMN remote INTEGER NOT NULL DEFAULT 0 CHECK (remote IN (0, 1));
