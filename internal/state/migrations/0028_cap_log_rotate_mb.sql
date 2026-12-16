-- A site log now rotates at 1024 MB at most; a larger setting saved before that is lowered.
UPDATE log_rotation SET rotate_mb = 1024 WHERE rotate_mb > 1024;
