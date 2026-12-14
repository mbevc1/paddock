-- Each owner has one primary user, who goes only with the owner. Existing owners get their
-- oldest user.
ALTER TABLE users ADD COLUMN is_primary INTEGER NOT NULL DEFAULT 0
    CHECK (is_primary IN (0, 1) AND (role = 'owner' OR is_primary = 0));
UPDATE users SET is_primary = 1
    WHERE id IN (SELECT min(id) FROM users WHERE role = 'owner' GROUP BY owner_id);
CREATE UNIQUE INDEX users_one_primary ON users (owner_id) WHERE is_primary = 1;
