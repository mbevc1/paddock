-- Whether a site's front proxies plain HTTP to it instead of redirecting to HTTPS (§7.4).
ALTER TABLE vhosts ADD COLUMN allow_http INTEGER NOT NULL DEFAULT 0;
