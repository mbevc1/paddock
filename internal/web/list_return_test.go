package web

import (
	"encoding/json"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"testing"

	"github.com/mbevc1/paddock/internal/agent"
	"github.com/mbevc1/paddock/internal/agent/ops"
	"github.com/mbevc1/paddock/internal/api"
	"github.com/mbevc1/paddock/internal/state"
	"github.com/mbevc1/paddock/internal/web/store"
)

func TestJobPollKeepsTheListFilter(t *testing.T) {
	h := newHarness(t)
	h.user("alice", store.RoleOwner, 3)
	h.agent.on("job.get", func(*api.Actor, string, json.RawMessage) (any, error) {
		return agent.JobView{ID: "0123456789abcdef0123456789abcdef", Op: "vhost.disable", Status: state.JobSucceeded}, nil
	})
	b := h.browser()
	b.login("alice", ownerPassword)
	next := url.QueryEscape("/vhosts?page=2&status=active")
	b.header = http.Header{"Hx-Request": {"true"}}
	rec := b.do("GET", "/jobs/0123456789abcdef0123456789abcdef?next="+next, nil)
	b.header = nil
	if got := rec.Header().Get("HX-Redirect"); !strings.HasPrefix(got, "/vhosts?page=2&status=active&flash=Done.&flash_sig=") {
		t.Errorf("HX-Redirect = %q", got)
	}
	wantRedirect(t, b.do("GET", "/jobs/0123456789abcdef0123456789abcdef?next="+next, nil), "/vhosts?page=2&status=active&flash=Done.")
}

func TestDeleteReturnsToTheList(t *testing.T) {
	h, b := vhostBrowser(t)
	h.agent.on("vhost.delete", func(*api.Actor, string, json.RawMessage) (any, error) {
		return api.JobResult{JobID: "0123456789abcdef0123456789abcdef"}, nil
	})
	for next, want := range map[string]string{
		"/vhosts?page=2&status=active": "/vhosts?page=2&status=active",
		"/vhosts":                      "/vhosts",
		"/dashboard":                   "/dashboard",
		"":                             "/vhosts",
		"/vhosts/v00006":               "/vhosts",
		"/vhosts/v00006/logs":          "/vhosts",
	} {
		form := url.Values{"confirm": {"shop.example.com"}}
		if next != "" {
			form.Set("next", next)
		}
		wantRedirect(t, b.do("POST", "/vhosts/v00006/delete", form), "/jobs/0123456789abcdef0123456789abcdef?next="+url.QueryEscape(want))
	}
}

func TestVhostsPageSearchFoldsUnicodeCase(t *testing.T) {
	h, b := adminOverviewHarness(t)
	h.agent.on("vhost.list", func(*api.Actor, string, json.RawMessage) (any, error) {
		return []ops.VhostView{{ID: "v00004", OwnerID: 3, PHPVersion: "8.3", Status: "active", Primary: "xn--caf-dma.example"},
			{ID: "v00005", OwnerID: 3, PHPVersion: "8.3", Status: "active", Primary: "shop.example.com"}}, nil
	})
	body := b.do("GET", "/vhosts?q="+url.QueryEscape("CAFÉ"), nil).Body.String()
	if !strings.Contains(body, `<a href="/vhosts/v00004">`) || strings.Contains(body, `<a href="/vhosts/v00005">`) {
		t.Error("CAFÉ does not find xn--caf-dma.example alone")
	}
}

func TestVhostsPageWithTheAdminWindowClosed(t *testing.T) {
	h, b := adminOverviewHarness(t)
	h.agent.on("owner.list", func(*api.Actor, string, json.RawMessage) (any, error) {
		return nil, api.Errorf(api.CodeTOTPRequired, "admin code required")
	})
	body := b.do("GET", "/vhosts", nil).Body.String()
	wantBody(t, body, `<option value="3">owner 3</option>`, `<option value="4">owner 4</option>`,
		`<td class="wide-only"><span class="muted">owner 3</span></td>`, "Unlock admin actions on the")
	var ids []string
	body = b.do("GET", "/vhosts?owner=4", nil).Body.String()
	for _, id := range []string{"v00001", "v00002"} {
		if strings.Contains(body, `<a href="/vhosts/`+id+`">`) {
			ids = append(ids, id)
		}
	}
	if !slices.Equal(ids, []string{"v00002"}) {
		t.Errorf("owner 4 with the window closed shows %q", ids)
	}
	if strings.Contains(body, "/suspend") {
		t.Error("a closed admin window offers Suspend")
	}
}

func TestRowActionsReturnToTheList(t *testing.T) {
	list := "/vhosts?page=2&status=active"
	h, b := adminOverviewHarness(t)
	for _, op := range []string{"vhost.suspend", "vhost.resume"} {
		h.agent.on(op, func(*api.Actor, string, json.RawMessage) (any, error) {
			return api.JobResult{JobID: "0123456789abcdef0123456789abcdef"}, nil
		})
	}
	for _, path := range []string{"/admin/vhosts/v00001/suspend", "/admin/vhosts/v00002/resume"} {
		wantRedirect(t, b.do("POST", path, url.Values{"next": {list}}), "/jobs/0123456789abcdef0123456789abcdef?next="+url.QueryEscape(list))
	}

	oh, ob := vhostBrowser(t)
	for _, op := range []string{"vhost.disable", "vhost.enable"} {
		oh.agent.on(op, func(*api.Actor, string, json.RawMessage) (any, error) {
			return api.JobResult{JobID: "0123456789abcdef0123456789abcdef"}, nil
		})
	}
	for _, path := range []string{"/vhosts/v00006/disable", "/vhosts/v00006/enable"} {
		wantRedirect(t, ob.do("POST", path, url.Values{"next": {list}}), "/jobs/0123456789abcdef0123456789abcdef?next="+url.QueryEscape(list))
	}
}
