-- Library backups (§19.4) belong to an owner, not a vhost: owner_id is set and vhost_n NULL.
-- A server backup has neither.
ALTER TABLE backups ADD COLUMN owner_id INTEGER;
CREATE INDEX backups_owner ON backups (owner_id, started_at);
