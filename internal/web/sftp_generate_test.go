package web

import (
	"encoding/json"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/mbevc1/paddock/internal/agent"
	"github.com/mbevc1/paddock/internal/agent/ops"
	"github.com/mbevc1/paddock/internal/api"
	"github.com/mbevc1/paddock/internal/state"
)

const generatedJob = "0123456789abcdef0123456789abcdef"

// recordPassword makes op record the password it is sent and answer with result.
func recordPassword(h *harness, op string, result any) *string {
	var password string
	h.agent.on(op, func(_ *api.Actor, _ string, raw json.RawMessage) (any, error) {
		var args struct {
			Password string `json:"password"`
		}
		err := json.Unmarshal(raw, &args)
		password = args.Password
		return result, err
	})
	return &password
}

func TestVhostSFTPPasswordIsGenerated(t *testing.T) {
	h, b := vhostBrowser(t)
	sent := recordPassword(h, "access.password", nil)
	rec := b.do("POST", "/vhosts/v00006/access/password", url.Values{"generate": {"on"}})
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d", rec.Code)
	}
	body := rec.Body.String()
	if shown := shownPassword(t, body, "v00006"); shown != *sent || len(shown) != 20 {
		t.Errorf("shown %q, sent %q", shown, *sent)
	}
	wantBody(t, body, "SFTP password changed.")
}

func TestSFTPPasswordIsTypedOrGeneratedNotBoth(t *testing.T) {
	h, b := vhostBrowser(t)
	sent := recordPassword(h, "access.password", nil)
	wantRedirect(t, b.do("POST", "/vhosts/v00006/access/password", url.Values{"password": {"a long enough password"}, "generate": {"on"}}),
		"/vhosts/v00006?error=")
	wantRedirect(t, b.do("POST", "/vhosts/v00006/access/password", url.Values{}), "/vhosts/v00006?error=")
	if *sent != "" {
		t.Errorf("the agent was asked to set %q", *sent)
	}
	wantRedirect(t, b.do("POST", "/vhosts/v00006/access/password", url.Values{"password": {"a long enough password"}}), "/vhosts/v00006?flash=")
	if *sent != "a long enough password" {
		t.Errorf("typed password sent as %q", *sent)
	}
}

// A new account's generated password shows on the job page, which then stays put when the job
// ends instead of moving on and losing it.
func TestVhostSFTPAccountWithAGeneratedPassword(t *testing.T) {
	h, b := vhostBrowser(t)
	sent := recordPassword(h, "access.create", api.JobResult{JobID: generatedJob})
	status := state.JobRunning
	h.agent.on("job.get", func(*api.Actor, string, json.RawMessage) (any, error) {
		return agent.JobView{ID: generatedJob, Op: "access.create", Status: status}, nil
	})
	rec := b.do("POST", "/vhosts/v00006/access", url.Values{"generate": {"on"}, "key": {""}})
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, location %q", rec.Code, rec.Header().Get("Location"))
	}
	body := rec.Body.String()
	if shown := shownPassword(t, body, "v00006"); shown != *sent || len(shown) != 20 {
		t.Errorf("shown %q, sent %q", shown, *sent)
	}
	poll := `hx-get="/jobs/` + generatedJob + `?next=/vhosts/v00006&keep=1"`
	wantBody(t, body, poll, `<h1 id="job-title">Working</h1>`)
	if strings.Count(body, "<h1") != 1 {
		t.Error("the job page has more than one heading")
	}

	status = state.JobSucceeded
	b.header = http.Header{"Hx-Request": {"true"}}
	rec = b.do("GET", "/jobs/"+generatedJob+"?next=%2Fvhosts%2Fv00006&keep=1", nil)
	if rec.Header().Get("HX-Redirect") != "" {
		t.Errorf("the job page moved on: %q", rec.Header().Get("HX-Redirect"))
	}
	wantBody(t, rec.Body.String(), `<a class="button" href="/vhosts/v00006">Continue</a>`, `<h1 id="job-title" hx-swap-oob="true">Done</h1>`)
	b.header = nil
	if rec := b.do("GET", "/jobs/"+generatedJob+"?next=%2Fvhosts%2Fv00006", nil); rec.Code != http.StatusSeeOther {
		t.Errorf("a job page without keep = %d, want a redirect", rec.Code)
	}
}

func TestOwnerSFTPAccountWithAGeneratedPassword(t *testing.T) {
	h, b := sftpBrowser(t, ops.OwnerAccountDetail{Account: "o00003", Keys: []ops.KeyView{}, Folders: []string{}})
	sent := recordPassword(h, "owner.account.create", api.JobResult{JobID: generatedJob})
	h.agent.on("job.get", func(*api.Actor, string, json.RawMessage) (any, error) {
		return agent.JobView{ID: generatedJob, Op: "owner.account.create", Status: state.JobRunning}, nil
	})
	body := b.do("POST", "/sftp", url.Values{"generate": {"on"}}).Body.String()
	if shown := shownPassword(t, body, "o00003"); shown != *sent || len(shown) != 20 {
		t.Errorf("shown %q, sent %q", shown, *sent)
	}
	wantBody(t, b.do("GET", "/sftp", nil).Body.String(), `<input type="checkbox" name="generate"> Generate a password`)
}

func TestOwnerSFTPPasswordIsGenerated(t *testing.T) {
	h, b := sftpBrowser(t, ops.OwnerAccountDetail{Account: "o00003", Exists: true, Keys: []ops.KeyView{}, Folders: []string{}})
	sent := recordPassword(h, "owner.account.password", nil)
	body := b.do("POST", "/sftp/password", url.Values{"generate": {"on"}}).Body.String()
	if shown := shownPassword(t, body, "o00003"); shown != *sent || len(shown) != 20 {
		t.Errorf("shown %q, sent %q", shown, *sent)
	}
	if strings.Count(body, `<section class="secret">`) != 1 {
		t.Error("the password is not shown exactly once on the page")
	}
}

func TestAdminGeneratesAnOwnersSFTPPassword(t *testing.T) {
	h, b := adminOverviewHarness(t)
	h.agent.on("owner.get", func(*api.Actor, string, json.RawMessage) (any, error) {
		return ops.OwnerView{ID: 3, Name: "Acme Ltd"}, nil
	})
	h.agent.on("owner.account.get", func(*api.Actor, string, json.RawMessage) (any, error) {
		return ops.OwnerAccountDetail{Account: "o00003", Exists: true, Keys: []ops.KeyView{}, Folders: []string{}, LibraryReaders: []string{}}, nil
	})
	h.agent.on("host.ssh.keys", func(*api.Actor, string, json.RawMessage) (any, error) { return []ops.HostKeyView{}, nil })
	sent := recordPassword(h, "owner.account.password", nil)
	rec := b.do("POST", "/admin/owners/3/sftp/password", url.Values{"generate": {"on"}})
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, location %q", rec.Code, rec.Header().Get("Location"))
	}
	body := rec.Body.String()
	if shown := shownPassword(t, body, "o00003"); shown != *sent || len(shown) != 20 {
		t.Errorf("shown %q, sent %q", shown, *sent)
	}
	wantBody(t, body, "<h1>Acme Ltd", "SFTP password changed.")
}
