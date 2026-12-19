-- How many users an owner may have besides its primary user.
ALTER TABLE limits ADD COLUMN max_collaborators INTEGER NOT NULL DEFAULT 3 CHECK (max_collaborators >= 0);
