package web

import (
	"context"
	"encoding/json"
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
	if fields := formFields(url.Values{"admin_password": {"x"}, "csrf": {"y"}, "totp": {"123456"}, "file": {"a.zip"}},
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

func TestSecretFormsConfirmInline(t *testing.T) {
	h, b := sftpBrowser(t, ops.OwnerAccountDetail{Account: "o00003", Keys: []ops.KeyView{}, Folders: []string{}})
	created := 0
	h.agent.on("owner.account.create", func(*api.Actor, string, json.RawMessage) (any, error) {
		created++
		return api.JobResult{JobID: "j1"}, nil
	})
	if body := b.do("GET", "/sftp", nil).Body.String(); strings.Contains(body, `name="confirm_password"`) {
		t.Error("a fresh session is asked for its password")
	}
	h.now = h.now.Add(stepUpWindow + time.Minute)
	if body := b.do("GET", "/sftp", nil).Body.String(); !strings.Contains(body, `<label>Your password <input name="confirm_password" type="password"`) {
		t.Fatal("the create form does not ask for the password once the window closed")
	}
	form := url.Values{"password": {"a long enough password"}, "confirm_password": {"wrong"}}
	wantRedirect(t, b.do("POST", "/sftp", form), "/?error=Wrong+password.")
	if created != 0 {
		t.Fatal("a wrong password reached the agent")
	}
	h.now = h.now.Add(time.Minute)
	form.Set("confirm_password", ownerPassword)
	wantRedirect(t, b.do("POST", "/sftp", form), "/jobs/j1?")
	if created != 1 {
		t.Fatalf("created %d accounts, want 1", created)
	}
	if body := b.do("GET", "/sftp", nil).Body.String(); strings.Contains(body, `name="confirm_password"`) {
		t.Error("the inline check did not restart the window")
	}
}

func TestSecretFormsConfirmInlineWithACode(t *testing.T) {
	ctx := context.Background()
	h, b := sftpBrowser(t, ops.OwnerAccountDetail{Account: "o00003", Exists: true, Keys: []ops.KeyView{}, Folders: []string{}})
	u, err := h.store.GetUserByName(ctx, "alice")
	if err != nil {
		t.Fatal(err)
	}
	secret := []byte("0123456789abcdefghij")
	if err := h.store.SetTOTPSecret(ctx, u.ID, secret); err != nil {
		t.Fatal(err)
	}
	set := 0
	h.agent.on("owner.account.password", func(*api.Actor, string, json.RawMessage) (any, error) {
		set++
		return nil, nil
	})
	h.now = h.now.Add(stepUpWindow + time.Minute)
	if body := b.do("GET", "/sftp", nil).Body.String(); !strings.Contains(body, `<label>Your authenticator code <input name="confirm_code"`) {
		t.Fatal("the password form does not ask an owner with an authenticator for a code")
	}
	form := url.Values{"password": {"another long password"}, "confirm_code": {auth.TOTPCode(secret, auth.TOTPStep(h.now))}}
	wantRedirect(t, b.do("POST", "/sftp/password", form), "/sftp?flash=")
	if set != 1 {
		t.Errorf("set the password %d times, want 1", set)
	}
}
