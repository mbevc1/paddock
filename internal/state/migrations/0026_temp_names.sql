-- The registered domain temporary names are made under, such as staging.example.net; empty
-- until an admin sets one.
CREATE TABLE temp_domain (
    id   INTEGER PRIMARY KEY CHECK (id = 1),
    name TEXT NOT NULL DEFAULT ''
);
INSERT INTO temp_domain (id) VALUES (1);

-- A site's temporary name, which the front serves instead of its domains while set.
ALTER TABLE vhosts ADD COLUMN temp_name TEXT;
CREATE UNIQUE INDEX vhosts_temp_name ON vhosts (temp_name) WHERE temp_name IS NOT NULL;
