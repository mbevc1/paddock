-- Replaces the unused invitations table of 0001, which no code wrote. A user with an invitation
-- signs in only after choosing a password through its link; only a hash of the token is stored.
DROP TABLE invitations;
CREATE TABLE invitations (
    user_id    INTEGER PRIMARY KEY REFERENCES users (id) ON DELETE CASCADE,
    token_hash TEXT NOT NULL UNIQUE,
    expires_at TEXT NOT NULL
);
