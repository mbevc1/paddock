package web

import (
	"encoding/json"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/mbevc1/paddock/internal/agent/ops"
	"github.com/mbevc1/paddock/internal/api"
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
	for _, want := range []string{`href="/sftp" aria-current="page">SFTP<`, "The account will be <code>o00003</code>", `<form method="post" action="/sftp" class="stack">`} {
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

	if !strings.Contains(body, `<form method="post" action="/sftp/library/enable" class="inline">`) {
		t.Error("the SFTP page does not offer to enable the library")
	}
	for i, op := range []string{"owner.library.enable", "owner.library.disable"} {
		h.agent.on(op, func(_ *api.Actor, _ string, args json.RawMessage) (any, error) {
			seen[op] = string(args)
			return api.JobResult{JobID: "l" + string(rune('1'+i))}, nil
		})
	}
	wantRedirect(t, b.do("POST", "/sftp/library/enable", url.Values{}), "/jobs/l1?next=%2Fsftp")
	wantRedirect(t, b.do("POST", "/sftp/library/disable", url.Values{}), "/jobs/l2?next=%2Fsftp")
	if seen["owner.library.enable"] != `{"owner_id":3}` || seen["owner.library.disable"] != `{"owner_id":3}` {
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
		wantRedirect(t, b.do(method, path, url.Values{"password": {"a long enough password"}}), "/admin/owners?error=Act+as+an+owner")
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
	if body := b.do("GET", "/sftp", nil).Body.String(); !strings.Contains(body, "The account will be <code>o00003</code>") {
		t.Error("an admin acting as owner 3 does not get the SFTP page")
	}
	if actor == nil || actor.OwnerID != 3 || actor.ImpersonatedBy == 0 {
		t.Errorf("actor = %+v", actor)
	}
}

func TestSFTPPageShowsTheLibrary(t *testing.T) {
	_, b := sftpBrowser(t, ops.OwnerAccountDetail{Account: "o00003", Exists: true, Keys: []ops.KeyView{}, Folders: []string{}, Library: true})
	body := b.do("GET", "/sftp", nil).Body.String()
	for _, want := range []string{"<code>lib/</code> on this account", `action="/sftp/library/disable"`, "archived on the server for 7 days"} {
		if !strings.Contains(body, want) {
			t.Errorf("SFTP page lacks %q", want)
		}
	}
	if strings.Contains(body, `action="/sftp/library/enable" `) {
		t.Error("the page offers a second library")
	}
}
