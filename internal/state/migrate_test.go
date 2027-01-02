package state

import (
	"context"
	"database/sql"
	"fmt"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// stateAt builds a state.db with only the migrations up to version applied, runs seed
// against it, and returns its path.
func stateAt(t *testing.T, version int, seed string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "state.db")
	db, err := sql.Open("sqlite", "file:"+path+"?_pragma=foreign_keys(1)")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	all, err := migrations()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.ExecContext(t.Context(), `CREATE TABLE schema_migrations (version INTEGER PRIMARY KEY, applied_at TEXT NOT NULL)`); err != nil {
		t.Fatal(err)
	}
	for _, m := range all[:version] {
		body, err := migrationFiles.ReadFile("migrations/" + m.name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := db.ExecContext(t.Context(), string(body)); err != nil {
			t.Fatalf("%s: %v", m.name, err)
		}
		if _, err := db.ExecContext(t.Context(), `INSERT INTO schema_migrations VALUES (?, '2026-11-19T00:00:00Z')`, m.version); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := db.ExecContext(t.Context(), seed); err != nil {
		t.Fatalf("seed: %v", err)
	}
	return path
}

const seedBeforeSFTPOnly = `
INSERT INTO owners (id, name, created_at) VALUES (1, 'acme', 't');
INSERT INTO limits VALUES (1, 5, 10240, 10, 10, 5, 1, '', 2048, 200, 512, 10, 20);
INSERT INTO php_versions VALUES ('8.3', 't');
INSERT INTO vhosts VALUES (1, 'v00001', 1, 1000000001, '8.3', 'active', 't');
INSERT INTO vhosts VALUES (2, 'v00002', 1, 1000000002, '8.3', 'active', 't');
INSERT INTO access_accounts VALUES ('v00001', 1, 'sftp', 't');
INSERT INTO ssh_keys (account, public_key, fingerprint, created_at) VALUES ('v00001', 'ssh-ed25519 AAAA', 'SHA256:x', 't');
`

func TestSFTPOnlyMigrationKeepsSFTPAccounts(t *testing.T) {
	ctx := context.Background()
	path := stateAt(t, 2, seedBeforeSFTPOnly)
	s, err := Open(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	acct, err := s.AccessAccountOf(ctx, 1)
	if err != nil || acct.Name != "v00001" {
		t.Errorf("SFTP account after the migration = %+v, %v", acct, err)
	}
	if keys, err := s.ListSSHKeys(ctx, "v00001"); err != nil || len(keys) != 1 {
		t.Errorf("keys after the migration = %v, %v", keys, err)
	}
	l, err := s.GetLimits(ctx, 1)
	if err != nil || l.MaxAccessAccounts != 5 {
		t.Errorf("limits after the migration = %+v, %v", l, err)
	}
	if err := s.CreateAccessAccount(ctx, 2, "v00002"); err != nil {
		t.Errorf("new account after the migration: %v", err)
	}
}

// Shell accounts have Linux users and jails on the host that only the previous release can
// remove, so the migration refuses rather than forget them.
func TestSFTPOnlyMigrationRefusesShellAccounts(t *testing.T) {
	path := stateAt(t, 2, seedBeforeSFTPOnly+`INSERT INTO access_accounts VALUES ('v00002', 2, 'shell', 't');`)
	_, err := Open(context.Background(), path)
	if err == nil || !strings.Contains(err.Error(), "v00002") || !strings.Contains(err.Error(), "previous release") {
		t.Fatalf("Open with a shell account = %v, want a refusal naming v00002", err)
	}
	again, err := Open(context.Background(), path)
	if err == nil {
		again.Close()
		t.Fatal("a refused migration was recorded as applied")
	}
}

const seedBeforeRedirects = `
INSERT INTO owners (id, name, created_at) VALUES (1, 'acme', 't');
INSERT INTO limits VALUES (1, 5, 10240, 10, 10, 5, 1, '', 2048, 200, 512, 10, 20);
INSERT INTO php_versions VALUES ('8.3', '2026-11-19T00:00:00Z');
INSERT INTO vhosts (n, id, owner_id, uid, php_version, status, created_at, php_memory_mb, suspended_by, library)
	VALUES (1, 'v00001', 1, 1000000001, '8.3', 'suspended', '2026-11-19T00:00:00Z', 256, 'owner', 1);
INSERT INTO vhosts (n, id, owner_id, uid, php_version, status, created_at) VALUES (3, 'v00003', 1, 1000000003, '8.3', 'active', '2026-11-19T00:00:00Z');
INSERT INTO domains VALUES ('a.example.com', 1, 1);
INSERT INTO databases VALUES ('v00001_app', 1, '2026-11-19T00:00:00Z');
INSERT INTO certs (vhost_n, source, updated_at) VALUES (1, 'acme', '2026-11-19T00:00:00Z');
DELETE FROM vhosts WHERE n = 3;
`

// The rebuild keeps every vhost, the rows that reference it, and the numbers used before.
func TestRedirectMigrationKeepsVhosts(t *testing.T) {
	ctx := context.Background()
	path := stateAt(t, 17, seedBeforeRedirects)
	s, err := Open(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	v, err := s.GetVhost(ctx, 1)
	if err != nil || v.PHPVersion != "8.3" || v.PHP.MemoryLimitMB != 256 || v.SuspendedBy != SuspendedByOwner ||
		!v.Library || v.IsRedirect() {
		t.Errorf("vhost after the migration = %+v, %v", v, err)
	}
	if d, err := s.Domains(ctx, 1); err != nil || len(d) != 1 {
		t.Errorf("domains after the migration = %v, %v", d, err)
	}
	if dbs, err := s.ListDatabases(ctx, 1); err != nil || len(dbs) != 1 {
		t.Errorf("databases after the migration = %v, %v", dbs, err)
	}
	if _, err := s.GetCert(ctx, 1); err != nil {
		t.Errorf("certificate after the migration: %v", err)
	}
	next, err := s.CreateVhost(ctx, 1, "8.3", "b.example.com", nil)
	if err != nil || next.N != 4 {
		t.Errorf("next vhost = %+v, %v; want number 4", next, err)
	}
	if err := s.DeleteVhost(ctx, 1); err != nil {
		t.Fatal(err)
	}
	if d, err := s.Domains(ctx, 1); err != nil || len(d) != 0 {
		t.Errorf("domains still cascade on delete: %v, %v", d, err)
	}
}

// Keys from before collaborators belong to no collaborator and keep working, and no owner
// counts as synced until the panel reports its users.
func TestCollaboratorMigrationKeepsKeysWorking(t *testing.T) {
	ctx := context.Background()
	s, err := Open(ctx, stateAt(t, 2, seedBeforeSFTPOnly))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	keys, err := s.ListSSHKeys(ctx, "v00001")
	if err != nil || len(keys) != 1 || !keys[0].Active || keys[0].AddedBy != 0 {
		t.Errorf("keys after the migration = %+v, %v", keys, err)
	}
	if acc, err := s.OwnerUserAccess(ctx, 1, 7); err != nil || acc.Synced {
		t.Errorf("owner 1 after the migration = %+v, %v", acc, err)
	}
}

const seedBeforeApps = `
INSERT INTO php_versions (version, installed_at) VALUES ('8.3', '2026-11-19T00:00:00Z');
INSERT INTO owners (id, name, created_at) VALUES (1, 'acme', '2026-11-19T00:00:00Z');
INSERT INTO vhosts (n, id, owner_id, uid, php_version, status, created_at, php_memory_mb, php_upload_mb, php_exec_s, suspended_by,
	library, allow_http, temp_name, mail_enabled, direct_mail_blocked)
	VALUES (1, 'v00001', 1, 1000000001, '8.3', 'suspended', '2026-11-19T00:00:00Z', 256, 64, 90, 'owner', 1, 1, 'x.tmp.example.com', 1, 1);
INSERT INTO vhosts (n, id, owner_id, uid, status, created_at, kind, redirect_url, redirect_code, redirect_keep_path, storage)
	VALUES (2, 'v00002', 1, 1000000002, 'active', '2026-11-19T00:00:00Z', 'redirect', 'https://example.org/', 302, 1, 1);
INSERT INTO vhosts (n, id, owner_id, uid, php_version, status, created_at) VALUES (5, 'v00005', 1, 1000000005, '8.3', 'active', '2026-11-19T00:00:00Z');
INSERT INTO domains VALUES ('a.example.com', 1, 1), ('b.example.com', 2, 1);
INSERT INTO databases VALUES ('v00001_app', 1, '2026-11-19T00:00:00Z');
INSERT INTO certs (vhost_n, source, updated_at) VALUES (1, 'acme', '2026-11-19T00:00:00Z');
INSERT INTO cron_jobs (vhost_n, schedule, script, created_at) VALUES (1, 'every 5m', 'public/x.php', '2026-11-19T00:00:00Z');
INSERT INTO owner_users (user_id, owner_id) VALUES (9, 1);
INSERT INTO collaborator_grants VALUES (9, 1), (9, 2);
DELETE FROM vhosts WHERE n = 5;
`

// The rebuild keeps every column of every vhost, the rows that reference it, the indexes and the
// numbers used before.
func TestAppMigrationKeepsVhosts(t *testing.T) {
	ctx := context.Background()
	path := stateAt(t, 36, seedBeforeApps)
	dump := func(s *sql.DB, query string) []string {
		t.Helper()
		rows, err := s.QueryContext(ctx, query)
		if err != nil {
			t.Fatal(err)
		}
		defer rows.Close()
		cols, err := rows.Columns()
		if err != nil {
			t.Fatal(err)
		}
		out := []string{strings.Join(cols, ",")}
		for rows.Next() {
			vals := make([]any, len(cols))
			ptrs := make([]any, len(cols))
			for i := range vals {
				ptrs[i] = &vals[i]
			}
			if err := rows.Scan(ptrs...); err != nil {
				t.Fatal(err)
			}
			out = append(out, fmt.Sprint(vals))
		}
		return out
	}
	queries := []string{
		`SELECT * FROM vhosts ORDER BY n`, `SELECT * FROM domains ORDER BY name`, `SELECT * FROM databases`, `SELECT * FROM certs`,
		`SELECT * FROM cron_jobs`, `SELECT * FROM collaborator_grants`, `SELECT seq FROM sqlite_sequence WHERE name = 'vhosts'`,
		`SELECT name, sql FROM sqlite_master WHERE type = 'index' AND tbl_name = 'vhosts' AND sql IS NOT NULL ORDER BY name`,
		`SELECT name FROM sqlite_master WHERE type = 'table' AND name LIKE 'vhosts%'`,
	}
	before := map[string][]string{}
	old, err := sql.Open("sqlite", "file:"+path)
	if err != nil {
		t.Fatal(err)
	}
	for _, q := range queries {
		before[q] = dump(old, q)
	}
	if err := old.Close(); err != nil {
		t.Fatal(err)
	}

	s, err := Open(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	for _, q := range queries {
		if got := dump(s.db, q); !slices.Equal(got, before[q]) {
			t.Errorf("%s\n got %q\nwant %q", q, got, before[q])
		}
	}
	site, err := s.GetVhost(ctx, 1)
	if err != nil || !site.IsSite() || site.TempName != "x.tmp.example.com" {
		t.Errorf("site = %+v, %v", site, err)
	}
	if r, err := s.GetVhost(ctx, 2); err != nil || !r.IsRedirect() || !r.Storage {
		t.Errorf("redirect = %+v, %v", r, err)
	}
	if err := s.DeleteVhost(ctx, 1); err != nil {
		t.Fatal(err)
	}
	if got := dump(s.db, `SELECT * FROM cron_jobs`); len(got) != 1 {
		t.Errorf("cron jobs no longer go with their vhost: %q", got)
	}
}
