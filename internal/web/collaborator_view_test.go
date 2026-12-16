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

// collaboratorBrowsers signs in alice, the owner's primary user, and bob, a collaborator. The
// site's SFTP account holds one key the owner added and one bob added.
func collaboratorBrowsers(t *testing.T) (*harness, *browser, *browser, store.User) {
	t.Helper()
	h, _ := vhostBrowser(t)
	bob := h.user("bob", store.RoleOwner, 3)
	h.agent.on("vhost.get", func(*api.Actor, string, json.RawMessage) (any, error) {
		return ops.VhostDetail{VhostView: ops.VhostView{ID: "v00006", OwnerID: 3, PHPVersion: "8.4", Status: "active", Primary: "shop.example.com"},
			Databases: []string{}, DBUsers: []ops.DBUserView{},
			Library: ops.VhostLibraryView{Available: true, Path: "/srv/lib/o00003"},
			Access: &ops.AccessView{Account: "v00006", Keys: []ops.KeyView{
				{Fingerprint: "SHA256:owners", PublicKey: "ssh-ed25519 AAAA owner"},
				{Fingerprint: "SHA256:bobs", PublicKey: "ssh-ed25519 AAAA bob", AddedBy: bob.ID},
			}}}, nil
	})
	h.agent.on("vhost.list", func(*api.Actor, string, json.RawMessage) (any, error) {
		return []ops.VhostView{{ID: "v00006", OwnerID: 3, Status: "active", Primary: "shop.example.com"}}, nil
	})
	for _, op := range []string{"owner.get", "usage.get"} {
		h.agent.on(op, func(*api.Actor, string, json.RawMessage) (any, error) {
			return nil, api.Errorf(api.CodeForbidden, "no")
		})
	}
	alice, bobs := h.browser(), h.browser()
	wantRedirect(t, alice.login("alice", ownerPassword), "/")
	wantRedirect(t, bobs.login("bob", ownerPassword), "/")
	return h, alice, bobs, bob
}

func TestCollaboratorIsRefusedOwnerWidePages(t *testing.T) {
	h, alice, bob, _ := collaboratorBrowsers(t)
	before := len(h.agent.calls)
	for _, r := range []struct{ method, path string }{
		{"GET", "/vhosts/new"}, {"POST", "/vhosts"}, {"GET", "/sftp"}, {"POST", "/sftp/library/create"},
		{"POST", "/vhosts/v00006/delete"}, {"POST", "/vhosts/v00006/access"},
		{"POST", "/vhosts/v00006/access/delete"}, {"POST", "/vhosts/v00006/access/password"},
		{"POST", "/vhosts/v00006/library"}, {"POST", "/vhosts/v00006/storage/on"}, {"POST", "/vhosts/v00006/storage/off"}, {"POST", "/vhosts/v00006/tempname/on"}, {"POST", "/vhosts/v00006/tempname/off"},
	} {
		if rec := bob.do(r.method, r.path, url.Values{}); rec.Code != http.StatusNotFound {
			t.Errorf("collaborator %s %s = %d, want 404", r.method, r.path, rec.Code)
		}
	}
	for _, c := range h.agent.calls[before:] {
		t.Errorf("a refused page reached the agent: %s", c.Op)
	}
	if rec := alice.do("GET", "/vhosts/new", nil); rec.Code == http.StatusNotFound {
		t.Error("the primary user is refused /vhosts/new")
	}
}

func TestCollaboratorSeesOnlyWhatTheyMayUse(t *testing.T) {
	h, alice, bob, bobUser := collaboratorBrowsers(t)
	owner := alice.do("GET", "/vhosts/v00006", nil).Body.String()
	page := bob.do("GET", "/vhosts/v00006", nil).Body.String()
	for _, want := range []string{
		`action="/vhosts/v00006/delete"`, `action="/vhosts/v00006/access/password"`, `action="/vhosts/v00006/access/delete"`,
		`action="/vhosts/v00006/library"`, `<input type="hidden" name="key" value="ssh-ed25519 AAAA owner">`,
	} {
		if !strings.Contains(owner, want) {
			t.Errorf("the primary user's vhost page lacks %s", want)
		}
		if strings.Contains(page, want) {
			t.Errorf("the collaborator's vhost page offers %s", want)
		}
	}
	wantBody(t, page, `action="/vhosts/v00006/keys"`, `<input type="hidden" name="key" value="ssh-ed25519 AAAA bob">`,
		"You can remove only the keys you added.")
	if strings.Contains(page, `<a href="/sftp">`) {
		t.Error("the collaborator's vhost page links the owner's SFTP page")
	}

	mark := len(h.agent.calls)
	dash := bob.do("GET", "/dashboard", nil).Body.String()
	if strings.Contains(dash, `href="/vhosts/new"`) || strings.Contains(bob.do("GET", "/vhosts", nil).Body.String(), `href="/vhosts/new"`) {
		t.Error("the collaborator is offered a new vhost")
	}
	if strings.Contains(dash, `href="/sftp"`) {
		t.Error("the collaborator's menu links the owner's SFTP page")
	}
	for _, c := range h.agent.calls[mark:] {
		if (c.Op == "owner.get" || c.Op == "usage.get") && c.Actor != nil && c.Actor.UserID == bobUser.ID {
			t.Errorf("the collaborator's dashboard asked for %s", c.Op)
		}
	}
	wantBody(t, dash, `href="/vhosts/v00006"`)
}
