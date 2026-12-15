package web

import (
	"encoding/json"
	"net/http"
	"net/url"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/mbevc1/paddock/internal/agent/ops"
	"github.com/mbevc1/paddock/internal/api"
	"github.com/mbevc1/paddock/internal/state"
	"github.com/mbevc1/paddock/internal/web/store"
)

func sftpBrowser(t *testing.T, detail ops.OwnerAccountDetail) (*harness, *browser) {
	t.Helper()
	h := newHarness(t)
	h.user("alice", store.RoleOwner, 3)
	h.agent.on("owner.account.get", func(*api.Actor, string, json.RawMessage) (any, error) { return detail, nil })
	h.agent.on("host.ssh.keys", func(*api.Actor, string, json.RawMessage) (any, error) {
		return []ops.HostKeyView{{Type: "ssh-ed25519", Fingerprint: "SHA256:host"}}, nil
	})
	b := h.browser()
	b.login("alice", ownerPassword)
	return h, b
}

func TestSFTPPageCreatesTheOwnerAccount(t *testing.T) {
	h, b := sftpBrowser(t, ops.OwnerAccountDetail{Account: "o00003", Keys: []ops.KeyView{}, Folders: []string{}})
	body := b.do("GET", "/sftp", nil).Body.String()
	for _, want := range []string{`href="/sftp" aria-current="page">SFTP<`, "It will be <code>o00003</code>", `<form method="post" action="/sftp" class="stack">`} {
		if !strings.Contains(body, want) {
			t.Errorf("SFTP page lacks %q", want)
		}
	}
	if strings.Contains(body, `action="/sftp/password"`) {
		t.Error("the page offers a password change before the account exists")
	}
	if got := h.agent.calls[len(h.agent.calls)-1]; got.Op != "owner.account.get" || got.Args != `{"owner_id":3}` {
		t.Errorf("last call = %+v", got)
	}

	var got ops.OwnerAccountArgs
	h.agent.on("owner.account.create", func(_ *api.Actor, _ string, args json.RawMessage) (any, error) {
		return api.JobResult{JobID: "j1"}, json.Unmarshal(args, &got)
	})
	wantRedirect(t, b.do("POST", "/sftp", url.Values{"password": {"a long enough password"}, "key": {" ssh-ed25519 AAAA laptop \n"}}), "/jobs/j1?next=%2Fsftp")
	if got.OwnerID != 3 || got.Owner != "" || got.Password != "a long enough password" || len(got.Keys) != 1 || got.Keys[0] != "ssh-ed25519 AAAA laptop" {
		t.Errorf("owner.account.create args = %+v", got)
	}
}

func TestSFTPPageManagesTheOwnerAccount(t *testing.T) {
	h, b := sftpBrowser(t, ops.OwnerAccountDetail{Account: "o00003", Exists: true,
		Keys:    []ops.KeyView{{Fingerprint: "SHA256:laptop", PublicKey: "ssh-ed25519 AAAA laptop"}},
		Folders: []string{"blog.example.com", "shop.example.com"}})
	body := b.do("GET", "/sftp", nil).Body.String()
	for _, want := range []string{
		"<code>sftp o00003@", ":blog.example.com/public/</code>", "<code>shop.example.com/</code>", "<code>SHA256:host</code>",
		`<form method="post" action="/sftp/password" class="inline">`, "<code>SHA256:laptop</code>",
		`<input type="hidden" name="key" value="ssh-ed25519 AAAA laptop">`, `action="/sftp/keys"`, `action="/sftp/delete"`,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("SFTP page lacks %q", want)
		}
	}

	seen := map[string]string{}
	for _, op := range []string{"owner.account.password", "owner.account.key.add", "owner.account.key.remove"} {
		h.agent.on(op, func(_ *api.Actor, _ string, args json.RawMessage) (any, error) {
			seen[op] = string(args)
			return nil, nil
		})
	}
	wantRedirect(t, b.do("POST", "/sftp/password", url.Values{"password": {"another long password"}}), "/sftp?flash=")
	wantRedirect(t, b.do("POST", "/sftp/keys", url.Values{"key": {"ssh-ed25519 AAAA desk\n"}}), "/sftp?flash=")
	wantRedirect(t, b.do("POST", "/sftp/keys/remove", url.Values{"key": {"ssh-ed25519 AAAA laptop"}}), "/sftp?flash=")
	for op, want := range map[string]string{
		"owner.account.password":   `{"owner_id":3,"password":"another long password"}`,
		"owner.account.key.add":    `{"owner_id":3,"public_key":"ssh-ed25519 AAAA desk"}`,
		"owner.account.key.remove": `{"owner_id":3,"public_key":"ssh-ed25519 AAAA laptop"}`,
	} {
		if seen[op] != want {
			t.Errorf("%s args = %s, want %s", op, seen[op], want)
		}
	}

	h.agent.on("owner.account.delete", func(_ *api.Actor, _ string, args json.RawMessage) (any, error) {
		seen["delete"] = string(args)
		return api.JobResult{JobID: "j2"}, nil
	})
	wantRedirect(t, b.do("POST", "/sftp/delete", url.Values{}), "/jobs/j2?next=%2Fsftp")
	if seen["delete"] != `{"owner_id":3}` {
		t.Errorf("owner.account.delete args = %s", seen["delete"])
	}

	if !strings.Contains(body, `<form method="post" action="/sftp/library/create" class="inline">`) {
		t.Error("the SFTP page does not offer to create the library")
	}
	for i, op := range []string{"owner.library.create", "owner.library.remove"} {
		h.agent.on(op, func(_ *api.Actor, _ string, args json.RawMessage) (any, error) {
			seen[op] = string(args)
			return api.JobResult{JobID: "l" + string(rune('1'+i))}, nil
		})
	}
	wantRedirect(t, b.do("POST", "/sftp/library/create", url.Values{}), "/jobs/l1?next=%2Fsftp")
	wantRedirect(t, b.do("POST", "/sftp/library/remove", url.Values{}), "/jobs/l2?next=%2Fsftp")
	if seen["owner.library.create"] != `{"owner_id":3}` || seen["owner.library.remove"] != `{"owner_id":3}` {
		t.Errorf("library args = %q", seen)
	}

	h.agent.on("owner.account.key.add", func(*api.Actor, string, json.RawMessage) (any, error) {
		return nil, api.Errorf(api.CodeConflict, "key SHA256:desk is already authorized")
	})
	wantRedirect(t, b.do("POST", "/sftp/keys", url.Values{"key": {"ssh-ed25519 AAAA desk"}}), "/sftp?error=key+SHA256")
}

func TestSFTPPageNeedsAnOwner(t *testing.T) {
	h, b := adminOverviewHarness(t)
	if body := b.do("GET", "/dashboard", nil).Body.String(); strings.Contains(body, `href="/sftp"`) {
		t.Error("an admin acting as no owner sees the SFTP link")
	}
	before := len(h.agent.calls)
	for _, path := range []string{"/sftp", "/sftp/password", "/sftp/keys"} {
		method := http.MethodPost
		if path == "/sftp" {
			method = http.MethodGet
		}
		wantRedirect(t, b.do(method, path, url.Values{"password": {"a long enough password"}}), "/admin/owners?error=Open+an+owner")
	}
	for _, c := range h.agent.calls[before:] {
		if strings.HasPrefix(c.Op, "owner.account.") {
			t.Errorf("an admin acting as no owner reached %s", c.Op)
		}
	}

	h.agent.on("owner.get", func(*api.Actor, string, json.RawMessage) (any, error) {
		return ops.OwnerView{ID: 3, Name: "Acme Ltd"}, nil
	})
	var actor *api.Actor
	h.agent.on("owner.account.get", func(a *api.Actor, _ string, _ json.RawMessage) (any, error) {
		actor = a
		return ops.OwnerAccountDetail{Account: "o00003"}, nil
	})
	wantRedirect(t, b.do("POST", "/admin/owners/3/impersonate", url.Values{"next": {"/sftp"}}), "/sftp?")
	if body := b.do("GET", "/sftp", nil).Body.String(); !strings.Contains(body, "It will be <code>o00003</code>") {
		t.Error("an admin acting as owner 3 does not get the SFTP page")
	}
	if actor == nil || actor.OwnerID != 3 || actor.ImpersonatedBy == 0 {
		t.Errorf("actor = %+v", actor)
	}
}

func TestSFTPPageShowsTheLibrary(t *testing.T) {
	_, b := sftpBrowser(t, ops.OwnerAccountDetail{Account: "o00003", Exists: true, Keys: []ops.KeyView{}, Folders: []string{}, Library: true})
	body := b.do("GET", "/sftp", nil).Body.String()
	for _, want := range []string{"<code>lib/</code> on this account", `action="/sftp/library/remove"`, "Its files are removed. Only its backups, if any, keep a copy.", "No vhost reads it yet"} {
		if !strings.Contains(body, want) {
			t.Errorf("SFTP page lacks %q", want)
		}
	}
	if strings.Contains(body, `action="/sftp/library/create" `) {
		t.Error("the page offers a second library")
	}
}

func TestVhostPageSetsTheLibrary(t *testing.T) {
	h, b := vhostBrowser(t)
	detail := func(lib ops.VhostLibraryView) {
		h.agent.on("vhost.get", func(*api.Actor, string, json.RawMessage) (any, error) {
			return ops.VhostDetail{VhostView: ops.VhostView{ID: "v00006", OwnerID: 3, PHPVersion: "8.4", Status: "active", Primary: "shop.example.com"},
				Databases: []string{}, DBUsers: []ops.DBUserView{}, Library: lib}, nil
		})
	}
	detail(ops.VhostLibraryView{})
	if body := b.do("GET", "/vhosts/v00006", nil).Body.String(); !strings.Contains(body, `creating the library on the <a href="/sftp">SFTP page</a>`) ||
		strings.Contains(body, `action="/vhosts/v00006/library"`) {
		t.Error("a vhost whose owner has no library does not point to the SFTP page")
	}
	detail(ops.VhostLibraryView{Available: true, Path: "/srv/lib/o00003"})
	body := b.do("GET", "/vhosts/v00006", nil).Body.String()
	if !strings.Contains(body, `<input type="hidden" name="enabled" value="on">`) || !strings.Contains(body, "<code>/srv/lib/o00003/</code>") {
		t.Error("the vhost page does not offer to turn the library on")
	}
	detail(ops.VhostLibraryView{Available: true, Enabled: true, Path: "/srv/lib/o00003"})
	body = b.do("GET", "/vhosts/v00006", nil).Body.String()
	if !strings.Contains(body, `<input type="hidden" name="enabled" value="off">`) ||
		!strings.Contains(body, "require '/srv/lib/o00003/vendor/autoload.php';") {
		t.Error("the vhost page does not show the library in use")
	}

	var got []string
	h.agent.on("vhost.library.set", func(_ *api.Actor, _ string, args json.RawMessage) (any, error) {
		got = append(got, string(args))
		return api.JobResult{JobID: "j9"}, nil
	})
	wantRedirect(t, b.do("POST", "/vhosts/v00006/library", url.Values{"enabled": {"on"}}), "/jobs/j9?next=%2Fvhosts%2Fv00006")
	wantRedirect(t, b.do("POST", "/vhosts/v00006/library", url.Values{"enabled": {"off"}}), "/jobs/j9?")
	if want := []string{`{"vhost_id":"v00006","enabled":true}`, `{"vhost_id":"v00006","enabled":false}`}; !slices.Equal(got, want) {
		t.Errorf("vhost.library.set args = %q", got)
	}
}

func TestSFTPPageNamesTheLibraryReaders(t *testing.T) {
	_, b := sftpBrowser(t, ops.OwnerAccountDetail{Account: "o00003", Exists: true, Keys: []ops.KeyView{}, Folders: []string{"a.example.com", "b.example.com"},
		Library: true, LibraryReaders: []string{"a.example.com", "b.example.com"}})
	body := b.do("GET", "/sftp", nil).Body.String()
	for _, want := range []string{"Read by a.example.com, b.example.com.", "Remove the library? a.example.com, b.example.com stop reading it", "<code>/srv/lib/o00003/</code>"} {
		if !strings.Contains(body, want) {
			t.Errorf("SFTP page lacks %q", want)
		}
	}
}

func TestOwnerPageManagesTheSFTPAccount(t *testing.T) {
	h, b := adminOverviewHarness(t)
	h.agent.on("owner.get", func(*api.Actor, string, json.RawMessage) (any, error) {
		return ops.OwnerView{ID: 3, Name: "Acme Ltd"}, nil
	})
	var getArgs string
	h.agent.on("owner.account.get", func(_ *api.Actor, _ string, args json.RawMessage) (any, error) {
		getArgs = string(args)
		return ops.OwnerAccountDetail{Account: "o00003", Exists: true, Keys: []ops.KeyView{}, Folders: []string{"shop.example.com"}, LibraryReaders: []string{}}, nil
	})
	h.agent.on("host.ssh.keys", func(*api.Actor, string, json.RawMessage) (any, error) { return []ops.HostKeyView{}, nil })
	body := b.do("GET", "/admin/owners/3", nil).Body.String()
	for _, want := range []string{"<h2>SFTP account</h2>", "<code>sftp o00003@", `action="/admin/owners/3/sftp/password"`,
		`action="/admin/owners/3/sftp/library/create"`, `action="/admin/owners/3/sftp/delete"`, "several of the owner&#39;s vhosts"} {
		if !strings.Contains(body, want) {
			t.Errorf("owner page lacks %q", want)
		}
	}
	if getArgs != `{"owner_id":3}` {
		t.Errorf("owner.account.get args = %s", getArgs)
	}

	var actor *api.Actor
	var args string
	h.agent.on("owner.library.create", func(a *api.Actor, _ string, raw json.RawMessage) (any, error) {
		actor, args = a, string(raw)
		return api.JobResult{JobID: "j7"}, nil
	})
	wantRedirect(t, b.do("POST", "/admin/owners/3/sftp/library/create", url.Values{}), "/jobs/j7?next=%2Fadmin%2Fowners%2F3")
	if args != `{"owner_id":3}` || actor == nil || actor.Role != api.RoleAdmin {
		t.Errorf("owner.library.create: actor %+v, args %s", actor, args)
	}
	h.agent.on("owner.account.key.add", func(_ *api.Actor, _ string, raw json.RawMessage) (any, error) {
		args = string(raw)
		return nil, nil
	})
	wantRedirect(t, b.do("POST", "/admin/owners/3/sftp/keys", url.Values{"key": {"ssh-ed25519 AAAA desk"}}), "/admin/owners/3?flash=")
	if args != `{"owner_id":3,"public_key":"ssh-ed25519 AAAA desk"}` {
		t.Errorf("owner.account.key.add args = %s", args)
	}

	// The page still works when the account cannot be read.
	h.agent.on("owner.account.get", func(*api.Actor, string, json.RawMessage) (any, error) {
		return nil, api.Errorf(api.CodeApplyFailed, "boom")
	})
	if rec := b.do("GET", "/admin/owners/3", nil); rec.Code != http.StatusOK || strings.Contains(rec.Body.String(), "<h2>SFTP account</h2>") {
		t.Errorf("owner page with an unreadable account = %d", rec.Code)
	}
}

func TestOwnerSFTPRoutesMatchForAdmins(t *testing.T) {
	h := newHarness(t)
	rt := &Router{}
	h.srv.routes(rt)
	routes := map[string]Route{}
	for _, r := range rt.routes {
		routes[r.Method+" "+r.Pattern] = r
	}
	n := 0
	for key, r := range routes {
		rest, ok := strings.CutPrefix(key, "POST /sftp")
		if !ok {
			continue
		}
		n++
		a, ok := routes["POST /admin/owners/{id}/sftp"+rest]
		if !ok || a.Perm != PermOwners || a.StepUp != r.StepUp || a.Secret != r.Secret {
			t.Errorf("admin route for %s = %+v, want it with %s, step-up %v, secret %v", key, a.Pattern, PermOwners, r.StepUp, r.Secret)
		}
	}
	if n != 13 {
		t.Errorf("found %d owner SFTP routes, want 13", n)
	}
}

func TestSFTPPageManagesLibraryFiles(t *testing.T) {
	h, b := sftpBrowser(t, ops.OwnerAccountDetail{Account: "o00003", Exists: true, Keys: []ops.KeyView{}, Folders: []string{}, Library: true, LibraryReaders: []string{}})
	h.agent.on("owner.library.archives.list", func(*api.Actor, string, json.RawMessage) (any, error) {
		return []ops.DumpFile{{Name: "vendor.zip", Size: 2048}}, nil
	})
	body := b.do("GET", "/sftp", nil).Body.String()
	wantBody(t, body, "<h4>Library files</h4>", "<code>vendor.zip</code>", `action="/sftp/library/extract"`, `<option>vendor.zip</option>`,
		`action="/sftp/library/export"`, `action="/sftp/library/archives/download"`, `action="/sftp/library/archives/delete"`)

	seen := map[string]string{}
	for _, op := range []string{"owner.library.extract", "owner.library.export"} {
		h.agent.on(op, func(_ *api.Actor, _ string, args json.RawMessage) (any, error) {
			seen[op] = string(args)
			return api.JobResult{JobID: "x1"}, nil
		})
	}
	h.agent.on("owner.library.archives.delete", func(_ *api.Actor, _ string, args json.RawMessage) (any, error) {
		seen["delete"] = string(args)
		return nil, nil
	})
	wantRedirect(t, b.do("POST", "/sftp/library/extract", url.Values{"file": {"vendor.zip"}, "target": {" /acme/ "}, "unwrap": {"on"}}), "/jobs/x1?next=%2Fsftp")
	wantRedirect(t, b.do("POST", "/sftp/library/export", url.Values{}), "/jobs/x1?next=%2Fsftp")
	wantRedirect(t, b.do("POST", "/sftp/library/archives/delete", url.Values{"file": {"vendor.zip"}}), "/sftp?flash=Archive+deleted.")
	for k, want := range map[string]string{
		"owner.library.extract": `{"owner_id":3,"file":"vendor.zip","target":"acme","replace":false,"unwrap":true}`,
		"owner.library.export":  `{"owner_id":3}`,
		"delete":                `{"owner_id":3,"file":"vendor.zip"}`,
	} {
		if seen[k] != want {
			t.Errorf("%s args = %s, want %s", k, seen[k], want)
		}
	}

	f, err := os.CreateTemp(t.TempDir(), "a")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.WriteString("PK"); err != nil {
		t.Fatal(err)
	}
	if _, err := f.Seek(0, 0); err != nil {
		t.Fatal(err)
	}
	var asked string
	h.agent.onFile("owner.library.archives.open", func(args json.RawMessage) (*os.File, any, error) {
		asked = string(args)
		return f, ops.DumpFile{Name: "vendor.zip", Size: 2}, nil
	})
	rec := b.do("POST", "/sftp/library/archives/download", url.Values{"file": {"vendor.zip"}})
	if rec.Code != http.StatusOK || rec.Body.String() != "PK" || !strings.Contains(rec.Header().Get("Content-Disposition"), `filename=vendor.zip`) {
		t.Errorf("download = %d %q %q", rec.Code, rec.Body.String(), rec.Header().Get("Content-Disposition"))
	}
	if asked != `{"owner_id":3,"file":"vendor.zip"}` {
		t.Errorf("open args = %s", asked)
	}
}

func TestSFTPPageRestoresLibraryBackups(t *testing.T) {
	h, b := sftpBrowser(t, ops.OwnerAccountDetail{Account: "o00003", Exists: true, Keys: []ops.KeyView{}, Folders: []string{}, Library: true, LibraryReaders: []string{}})
	h.agent.on("owner.library.archives.list", func(*api.Actor, string, json.RawMessage) (any, error) { return []ops.DumpFile{}, nil })
	var listed string
	done := time.Date(2026, 12, 7, 3, 1, 0, 0, time.UTC)
	h.agent.on("backup.list", func(_ *api.Actor, _ string, args json.RawMessage) (any, error) {
		listed = string(args)
		return []ops.BackupRecordView{
			{Folder: "o00003/20261207-030000", Plan: "nightly", Result: state.BackupOK, FinishedAt: done, Files: 42},
			{Folder: "o00003/20261206-030000", Result: state.BackupFailed, FinishedAt: done},
		}, nil
	})
	body := b.do("GET", "/sftp", nil).Body.String()
	if listed != `{"vhost_id":"library-o00003"}` {
		t.Errorf("backup.list args = %s", listed)
	}
	wantBody(t, body, "<h4>Library backups</h4>", `2026-12-07 03:01 UTC <span class="muted">42 files, by nightly</span>`,
		`action="/sftp/library/backups/restore"`, `action="/sftp/library/backups/download"`,
		`<input type="hidden" name="backup" value="20261207-030000">`)
	if strings.Contains(body, "20261206-030000") {
		t.Error("a failed backup is offered for restore")
	}

	var asked []string
	for _, op := range []string{"owner.library.restore", "owner.library.backup.download"} {
		h.agent.on(op, func(_ *api.Actor, _ string, args json.RawMessage) (any, error) {
			asked = append(asked, op+" "+string(args))
			return api.JobResult{JobID: "0123456789abcdef0123456789abcdef"}, nil
		})
	}
	for _, p := range []string{"/sftp/library/backups/restore", "/sftp/library/backups/download"} {
		wantRedirect(t, b.do("POST", p, url.Values{"backup": {"20261207-030000"}}), "/jobs/")
	}
	want := []string{`owner.library.restore {"owner_id":3,"backup":"20261207-030000"}`,
		`owner.library.backup.download {"owner_id":3,"backup":"20261207-030000"}`}
	if !slices.Equal(asked, want) {
		t.Errorf("agent calls = %q, want %q", asked, want)
	}

	h.agent.on("backup.list", func(*api.Actor, string, json.RawMessage) (any, error) { return []ops.BackupRecordView{}, nil })
	wantBody(t, b.do("GET", "/sftp", nil).Body.String(), "No backups yet. Backup plans of all vhosts, or of this owner, include the library.")
}
