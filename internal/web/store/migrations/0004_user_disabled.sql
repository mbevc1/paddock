-- Set when an admin disables one of an owner's users. `disabled` follows the owner, so enabling
-- the owner again leaves this user disabled.
ALTER TABLE users ADD COLUMN user_disabled INTEGER NOT NULL DEFAULT 0
    CHECK (user_disabled IN (0, 1) AND (role = 'owner' OR user_disabled = 0));
