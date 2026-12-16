-- How many days the agent keeps rotated site logs, and the size that rotates a log early.
CREATE TABLE log_rotation (
    id        INTEGER PRIMARY KEY CHECK (id = 1),
    keep_days INTEGER NOT NULL DEFAULT 30,
    rotate_mb INTEGER NOT NULL DEFAULT 100
);
INSERT INTO log_rotation (id) VALUES (1);
