-- An owner's SFTP account o<owner> (§19.1) and its keys; the account's name and UID follow
-- from the owner ID.
CREATE TABLE owner_accounts (
    owner_id   INTEGER PRIMARY KEY REFERENCES owners (id),
    created_at TEXT NOT NULL
);

CREATE TABLE owner_account_keys (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    owner_id    INTEGER NOT NULL REFERENCES owner_accounts (owner_id) ON DELETE CASCADE,
    public_key  TEXT NOT NULL,
    fingerprint TEXT NOT NULL,
    created_at  TEXT NOT NULL,
    UNIQUE (owner_id, fingerprint)
);
