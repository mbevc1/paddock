-- The panel's owner users, mirrored so the agent can tell an owner's primary user from a
-- collaborator, who reaches only the vhosts granted to them. NULL until the panel syncs.
ALTER TABLE owners ADD COLUMN primary_user_id INTEGER;

CREATE TABLE owner_users (
    user_id  INTEGER PRIMARY KEY,
    owner_id INTEGER NOT NULL REFERENCES owners (id) ON DELETE CASCADE,
    disabled INTEGER NOT NULL DEFAULT 0 CHECK (disabled IN (0, 1))
);

CREATE TABLE collaborator_grants (
    user_id INTEGER NOT NULL REFERENCES owner_users (user_id) ON DELETE CASCADE,
    vhost_n INTEGER NOT NULL REFERENCES vhosts (n) ON DELETE CASCADE,
    PRIMARY KEY (user_id, vhost_n)
);

-- The collaborator who added a key; NULL for keys added by the primary user or an admin. A
-- collaborator's keys go with them.
ALTER TABLE ssh_keys ADD COLUMN added_by INTEGER REFERENCES owner_users (user_id) ON DELETE CASCADE;
