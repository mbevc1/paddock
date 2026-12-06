-- A disabled owner's users cannot sign in, and the agent keeps their SFTP accounts locked.
ALTER TABLE owners ADD COLUMN disabled INTEGER NOT NULL DEFAULT 0;
