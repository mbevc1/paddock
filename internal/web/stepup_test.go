package web

import (
	"context"
	"encoding/json"
	"fmt"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/mbevc1/paddock/internal/agent/ops"
	"github.com/mbevc1/paddock/internal/api"
	"github.com/mbevc1/paddock/internal/auth"
)

// hiddenFields returns the hidden inputs of the form posting to action in body.
func hiddenFields(t *testing.T, body, action string) url.Values {
	t.Helper()
	i := strings.Index(body, `action="`+action+`"`)
	if i < 0 {
		t.Fatalf("no form posts to %s in:\n%s", action, body)
	}
	form, _, found := strings.Cut(body[i:], "</form>")
	if !found {
		t.Fatalf("the form posting to %s does not end", action)
	}
	out := url.Values{}
	for _, m := range regexp.MustCompile(`<input type="hidden" name="([^"]+)" value="([^"]*)">`).FindAllStringSubmatch(form, -1) {
		out.Add(m[1], strings.ReplaceAll(m[2], "&#43;", "+"))
	}
	return out
}

func TestStepUpRepeatsTheInterruptedRequest(t *testing.T) {
	h, b := vhostBrowser(t)
	var deleted []string
	h.agent.on("files.archives.delete", func(_ *api.Actor, _ string, raw json.RawMessage) (any, error) {
		deleted = append(deleted, string(raw))
		return nil, nil
	})
	h.now = h.now.Add(stepUpWindow + time.Minute)

	b.header = http.Header{"Referer": {"https://panel.example.com:8443/vhosts/v00006"}}
	rec := b.do("POST", "/vhosts/v00006/files/delete", url.Values{"file": {"site.zip"}})
	b.header = nil
	if len(deleted) != 0 {
		t.Fatal("a stale session deleted a file")
	}
	if rec.Header().Get("Cache-Control") != "no-store" {
		t.Error("the confirm page may be cached")
	}
	confirm := hiddenFields(t, rec.Body.String(), "/reauth")
	if confirm.Get("action") != "/vhosts/v00006/files/delete" || confirm.Get("carry.file") != "site.zip" || confirm.Get("next") != "/vhosts/v00006" {
		t.Fatalf("confirm page carries %v", confirm)
	}
	if strings.Contains(rec.Body.String(), `name="code"`) {
		t.Error("an owner without an authenticator was offered a code")
	}

	confirm.Set("password", "wrong")
	if rec := b.do("POST", "/reauth", confirm); rec.Code != http.StatusUnauthorized || hiddenFields(t, rec.Body.String(), "/reauth").Get("carry.file") != "site.zip" {
		t.Errorf("a wrong password = %d and lost the request", rec.Code)
	}
	h.now = h.now.Add(time.Minute)
	confirm.Set("password", ownerPassword)
	rec = b.do("POST", "/reauth", confirm)
	again := hiddenFields(t, rec.Body.String(), "/vhosts/v00006/files/delete")
	if again.Get("file") != "site.zip" || again.Get("csrf") != b.csrf() || !strings.Contains(rec.Body.String(), "data-autosubmit") {
		t.Fatalf("continue page carries %v", again)
	}
	b.do("POST", "/vhosts/v00006/files/delete", again)
	if len(deleted) != 1 || !strings.Contains(deleted[0], `"site.zip"`) {
		t.Errorf("deleted = %v", deleted)
	}
}

// A form repeated without its fields could mean something else, such as no sites ticked.
func TestStepUpNeverRepeatsPartOfAForm(t *testing.T) {
	h, b := vhostBrowser(t)
	h.now = h.now.Add(stepUpWindow + time.Minute)
	b.header = http.Header{"Referer": {"https://panel.example.com:8443/vhosts/v00006"}}
	files := func(n int) url.Values {
		v := url.Values{}
		for i := range n {
			v.Add("file", fmt.Sprintf("site-%d.zip", i))
		}
		return v
	}
	body := b.do("POST", "/vhosts/v00006/files/delete", files(300)).Body.String()
	if got := hiddenFields(t, body, "/reauth"); len(got["carry.file"]) != 300 || got.Get("action") != "/vhosts/v00006/files/delete" {
		t.Errorf("the confirm page carries %d of 300 fields to %q", len(got["carry.file"]), got.Get("action"))
	}

	body = b.do("POST", "/vhosts/v00006/files/delete", files(maxCarriedFields+1)).Body.String()
	got := hiddenFields(t, body, "/reauth")
	if got.Get("action") != "" || len(got["carry.file"]) != 0 || got.Get("next") != "/vhosts/v00006" {
		t.Errorf("the confirm page repeats a form it could not carry: %v", got)
	}
	wantBody(t, body, "too large to keep")

	got = url.Values{"action": {"/vhosts/v00006/files/delete"}, "next": {"/vhosts/v00006"}, "password": {ownerPassword}}
	for i := range maxCarriedFields + 1 {
		got.Add("carry.file", fmt.Sprintf("site-%d.zip", i))
	}
	wantRedirect(t, b.do("POST", "/reauth", got), "/vhosts/v00006")
}

func TestStepUpLeavesPasswordsBehind(t *testing.T) {
	h := newHarness(t)
	h.user("alice", "owner", 3)
	b := h.browser()
	b.login("alice", ownerPassword)
	h.now = h.now.Add(stepUpWindow + time.Minute)
	b.header = http.Header{"Referer": {"https://panel.example.com:8443/security"}}
	body := b.do("POST", "/security/password", url.Values{"current": {ownerPassword}, "new": {"a much longer secret"}, "confirm": {"a much longer secret"}}).Body.String()
	b.header = nil
	if strings.Contains(body, ownerPassword) || strings.Contains(body, "a much longer secret") {
		t.Error("the confirm page echoes a password")
	}
	confirm := hiddenFields(t, body, "/reauth")
	if confirm.Get("action") != "" || confirm.Get("next") != "/security" {
		t.Errorf("the confirm page repeats a secret form: %v", confirm)
	}
	if fields, _ := formFields(url.Values{"admin_password": {"x"}, "csrf": {"y"}, "totp": {"123456"}, "file": {"a.zip"}},
		func(k string) (string, bool) { return k, true }); len(fields) != 1 || fields[0].Name != "file" {
		t.Errorf("carried %v", fields)
	}
}

// TestSecretFormsAreNotRepeated checks that every form with a password or code input posts to a
// route the confirm page does not repeat, so no such value is ever carried through it.
func TestSecretFormsAreNotRepeated(t *testing.T) {
	h := newHarness(t)
	rt := &Router{}
	h.srv.routes(rt)
	mux := http.NewServeMux()
	routes := map[string]Route{}
	for _, r := range rt.routes {
		key := r.Method + " " + r.Pattern
		routes[key] = r
		mux.Handle(key, http.NotFoundHandler())
	}
	forms := regexp.MustCompile(`(?s)<form [^>]*action="(/[^"]*)"[^>]*>(.*?)</form>`)
	secret := regexp.MustCompile(`type="password"|name="code"`)
	expr := regexp.MustCompile(`\{\{[^}]*\}\}`)
	checked := 0
	err := fs.WalkDir(templateFiles, "templates", func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		body, err := templateFiles.ReadFile(path)
		if err != nil {
			return err
		}
		for _, m := range forms.FindAllStringSubmatch(string(body), -1) {
			if !secret.MatchString(m[2]) {
				continue
			}
			req := httptest.NewRequestWithContext(context.Background(), "POST", expr.ReplaceAllString(m[1], "x"), nil)
			_, pattern := mux.Handler(req)
			r, ok := routes[pattern]
			if !ok || !r.StepUp {
				continue
			}
			checked++
			if !r.Secret {
				t.Errorf("%s posts a password or code to %s, which the confirm page would repeat", path, m[1])
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if checked == 0 {
		t.Error("no form with a secret was checked")
	}
}

func TestStepUpAcceptsAnOwnersTOTPCode(t *testing.T) {
	ctx := context.Background()
	h := newHarness(t)
	u := h.user("alice", "owner", 3)
	secret := []byte("0123456789abcdefghij")
	if err := h.store.SetTOTPSecret(ctx, u.ID, secret); err != nil {
		t.Fatal(err)
	}
	b := h.browser()
	b.login("alice", ownerPassword)
	b.do("POST", "/login/totp", url.Values{"code": {auth.TOTPCode(secret, auth.TOTPStep(h.now))}})
	h.now = h.now.Add(stepUpWindow + time.Minute)

	body := b.do("POST", "/vhosts/v00001/dumps/delete", url.Values{"file": {"a.sql"}}).Body.String()
	if !strings.Contains(body, `<input name="code" inputmode="numeric"`) {
		t.Fatal("the confirm page offers no code to an owner with an authenticator")
	}
	confirm := hiddenFields(t, body, "/reauth")
	confirm.Set("code", "000000")
	if rec := b.do("POST", "/reauth", confirm); rec.Code != http.StatusUnauthorized || !strings.Contains(rec.Body.String(), "That password or code did not work.") {
		t.Errorf("a wrong code = %d", rec.Code)
	}
	h.now = h.now.Add(time.Minute)
	confirm.Set("code", auth.TOTPCode(secret, auth.TOTPStep(h.now)))
	rec := b.do("POST", "/reauth", confirm)
	if got := hiddenFields(t, rec.Body.String(), "/vhosts/v00001/dumps/delete").Get("file"); got != "a.sql" {
		t.Errorf("a right code = %d, carried file %q", rec.Code, got)
	}
	if rec := b.do("POST", "/reauth", confirm); rec.Code != http.StatusUnauthorized {
		t.Errorf("a code used twice = %d", rec.Code)
	}
}

func TestStepUpAcceptsAnAdminsTOTPCode(t *testing.T) {
	h, admin := adminOverviewHarness(t)
	var asked string
	h.agent.on("admin.totp.verify", func(_ *api.Actor, _ string, raw json.RawMessage) (any, error) {
		asked = string(raw)
		return nil, nil
	})
	h.now = h.now.Add(stepUpWindow + time.Minute)
	rec := admin.do("POST", "/reauth", url.Values{"code": {"123456"}, "next": {"/admin/owners"}})
	wantRedirect(t, rec, "/admin/owners")
	var args ops.TOTPVerifyArgs
	if err := json.Unmarshal([]byte(asked), &args); err != nil || args.Code != "123456" {
		t.Errorf("asked the agent %s", asked)
	}
}

func TestOwnersConfirmOnTheConfirmPage(t *testing.T) {
	h, b := sftpBrowser(t, ops.OwnerAccountDetail{Account: "o00003", Keys: []ops.KeyView{}, Folders: []string{}})
	h.now = h.now.Add(stepUpWindow + time.Minute)
	if body := b.do("GET", "/sftp", nil).Body.String(); strings.Contains(body, `name="totp"`) {
		t.Error("an owner's form asks for an admin code")
	}
	if body := b.do("POST", "/sftp", url.Values{"password": {"a long enough password"}}).Body.String(); !strings.Contains(body, `<form method="post" action="/reauth"`) {
		t.Error("an owner's stale session is not sent to the confirm page")
	}
}

func TestAnOpenAdminWindowCountsAsTheCheck(t *testing.T) {
	h, b := adminOverviewHarness(t)
	h.agent.on("owner.get", func(*api.Actor, string, json.RawMessage) (any, error) {
		return ops.OwnerView{ID: 3, Name: "Acme Ltd"}, nil
	})
	h.agent.on("owner.account.get", func(*api.Actor, string, json.RawMessage) (any, error) {
		return ops.OwnerAccountDetail{Account: "o00003", Exists: true, Keys: []ops.KeyView{}, Folders: []string{}}, nil
	})
	h.agent.on("host.ssh.keys", func(*api.Actor, string, json.RawMessage) (any, error) { return []ops.HostKeyView{}, nil })
	enabled := 0
	h.agent.on("owner.library.create", func(*api.Actor, string, json.RawMessage) (any, error) {
		enabled++
		return api.JobResult{JobID: "l1"}, nil
	})
	wantRedirect(t, b.do("POST", "/admin/owners/3/impersonate", url.Values{"next": {"/sftp"}}), "/sftp?")
	h.now = h.now.Add(stepUpWindow + time.Minute)

	// The window is open, whether a code or root's command line opened it: no code on the
	// forms, and the action runs at once.
	if body := b.do("GET", "/sftp", nil).Body.String(); strings.Contains(body, `name="totp"`) {
		t.Error("the forms ask for a code while the admin window is open")
	}
	wantRedirect(t, b.do("POST", "/sftp/library/create", url.Values{}), "/jobs/l1?")

	// The window is closed: the forms ask for a code, which opens it.
	h.agent.on("owner.list", func(_ *api.Actor, totp string, _ json.RawMessage) (any, error) {
		switch totp {
		case "123456":
			return []ops.OwnerView{}, nil
		case "":
			return nil, api.Errorf(api.CodeTOTPRequired, "admin code required")
		}
		return nil, api.Errorf(api.CodeTOTPInvalid, "code rejected")
	})
	body := b.do("GET", "/sftp", nil).Body.String()
	if strings.Count(body, `<input name="totp" inputmode="numeric" pattern="[0-9]{6}" placeholder="Authenticator code"`) != 4 {
		t.Error("the forms do not ask for a code while the admin window is closed")
	}
	body = b.do("POST", "/sftp/library/create", url.Values{}).Body.String()
	if !strings.Contains(body, `<form method="post" action="/reauth"`) || strings.Contains(body, `name="password"`) {
		t.Error("an admin with a closed window and no code does not get the code-only confirm page")
	}
	if rec := b.do("POST", "/reauth", url.Values{"password": {ownerPassword}, "next": {"/sftp"}}); rec.Code != http.StatusUnauthorized {
		t.Errorf("an admin's password passed the confirm page: %d", rec.Code)
	}

	// A wrong code backs off, so even the right one waits.
	h.now = h.now.Add(time.Minute)
	wantRedirect(t, b.do("POST", "/sftp/library/create", url.Values{"totp": {"000000"}}), "/?error=That+code+did+not+work.")
	wantRedirect(t, b.do("POST", "/sftp/library/create", url.Values{"totp": {"123456"}}), "/?error=That+code+did+not+work.")
	h.now = h.now.Add(time.Minute)
	wantRedirect(t, b.do("POST", "/sftp/library/create", url.Values{"totp": {"123456"}}), "/jobs/l1?")
	if enabled != 2 {
		t.Errorf("enabled %d times, want 2", enabled)
	}
}
