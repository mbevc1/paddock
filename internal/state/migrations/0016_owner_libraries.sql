-- An owner's PHP library (§19.3); its folder and XFS project follow from the owner ID.
CREATE TABLE owner_libraries (
    owner_id   INTEGER PRIMARY KEY REFERENCES owners (id),
    created_at TEXT NOT NULL
);
