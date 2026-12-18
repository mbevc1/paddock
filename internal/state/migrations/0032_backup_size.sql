-- The size of what a backup holds, hard-linked files included; 0 for backups made before it was recorded.
ALTER TABLE backups ADD COLUMN size INTEGER NOT NULL DEFAULT 0 CHECK (size >= 0);
