package web

import (
	"encoding/json"
	"errors"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/mbevc1/paddock/internal/agent/ops"
	"github.com/mbevc1/paddock/internal/api"
	"github.com/mbevc1/paddock/internal/web/store"
)

// certsHarness gives the two vhosts of adminOverviewHarness a valid and an expiring
// certificate, and adds an expired, a failed and a pending one.
func certsHarness(t *testing.T) (*harness, *browser) {
	t.Helper()
	h, b := adminOverviewHarness(t)
	h.agent.on("vhost.list", func(_ *api.Actor, _ string, args json.RawMessage) (any, error) {
		var a ops.VhostListArgs
		if err := json.Unmarshal(args, &a); err != nil {
			return nil, err
		}
		all := []ops.VhostView{
			{ID: "v00001", OwnerID: 3, PHPVersion: "8.3", Status: "active", Primary: "shop.example.com"},
			{ID: "v00002", OwnerID: 3, PHPVersion: "8.2", Status: "suspended", Primary: "blog.example.org"},
			{ID: "v00003", OwnerID: 3, PHPVersion: "8.3", Status: "active", Primary: "old.example.net"},
			{ID: "v00004", OwnerID: 4, PHPVersion: "8.3", Status: "active", Primary: "dns.example.com"},
			{ID: "v00005", OwnerID: 4, PHPVersion: "8.3", Status: "active", Primary: "new.example.com"},
		}
		if a.OwnerID == 3 {
			return all[:3], nil
		}
		return all, nil
	})
	valid, soon, gone := h.now.Add(60*24*time.Hour), h.now.Add(3*24*time.Hour), h.now.Add(-24*time.Hour)
	h.agent.on("cert.summary", func(_ *api.Actor, _ string, args json.RawMessage) (any, error) {
		all := []ops.VhostCert{
			{VhostID: "v00001", Cert: ops.CertStatus{Source: "acme", NotAfter: &valid}},
			{VhostID: "v00002", Cert: ops.CertStatus{Source: "upload", NotAfter: &soon}},
			{VhostID: "v00003", Cert: ops.CertStatus{Source: "acme", NotAfter: &gone}},
			{VhostID: "v00004", Cert: ops.CertStatus{Source: "acme", Error: "urn:ietf:params:acme:error:dns"}},
			{VhostID: "v00005", Cert: ops.CertStatus{Source: "acme"}},
		}
		var a ops.VhostListArgs
		if err := json.Unmarshal(args, &a); err != nil {
			return nil, err
		}
		if a.OwnerID == 3 {
			return all[:3], nil
		}
		return all, nil
	})
	return h, b
}

var wantCertPills = []string{
	`<a class="badge active" href="/vhosts/v00001/cert" title="valid until 2027-01-16">valid</a>`,
	`<a class="badge warn" href="/vhosts/v00002/cert" title="uploaded, expires 2026-11-20">expires soon</a>`,
	`<a class="badge failed" href="/vhosts/v00003/cert" title="expired 2026-11-16">expired</a>`,
}

func TestVhostsListShowsCertificates(t *testing.T) {
	_, b := certsHarness(t)
	body := b.do("GET", "/vhosts", nil).Body.String()
	wantBody(t, body, `<th class="wide-only">Certificate</th>`)
	wantBody(t, body, wantCertPills...)
	wantBody(t, body,
		`<a class="badge failed" href="/vhosts/v00004/cert" title="urn:ietf:params:acme:error:dns">error</a>`,
		`<a class="badge" href="/vhosts/v00005/cert" title="pending">pending</a>`)
}

func TestOwnerPageListsVhostsLikeTheVhostsList(t *testing.T) {
	h, b := certsHarness(t)
	h.agent.on("owner.get", func(*api.Actor, string, json.RawMessage) (any, error) {
		return ops.OwnerView{ID: 3, Name: "Acme Ltd"}, nil
	})
	h.agent.on("owner.account.get", func(*api.Actor, string, json.RawMessage) (any, error) {
		return ops.OwnerAccountDetail{Account: "o00003"}, nil
	})
	head := func(body string) string {
		i := strings.Index(body, "<thead>")
		return body[i : i+strings.Index(body[i:], "</thead>")]
	}
	list := b.do("GET", "/vhosts", nil).Body.String()
	page := b.do("GET", "/admin/owners/3", nil).Body.String()
	if want := strings.Replace(head(list), `<th class="wide-only">Owner</th>`, "", 1); head(page) != want {
		t.Errorf("owner page columns\n%s\nwant the vhosts list's without Owner\n%s", head(page), want)
	}
	wantBody(t, page, wantCertPills...)
	wantBody(t, page, `<input type="hidden" name="next" value="/admin/owners/3">`, `action="/admin/vhosts/v00001/suspend"`)
	if strings.Contains(page, "dns.example.com") {
		t.Error("the owner page lists another owner's vhost")
	}
}

func TestVhostsListWithoutCertificates(t *testing.T) {
	h, b := certsHarness(t)
	h.agent.on("cert.summary", func(*api.Actor, string, json.RawMessage) (any, error) {
		return nil, errors.New("md-status answered 503")
	})
	body := b.do("GET", "/vhosts", nil).Body.String()
	if strings.Contains(body, `href="/vhosts/v00001/cert"`) {
		t.Error("a certificate pill shows without a certificate status")
	}
}

func TestOwnersSeeTheirCertificates(t *testing.T) {
	h, _ := certsHarness(t)
	h.user("alice", store.RoleOwner, 3)
	owner := h.browser()
	owner.login("alice", ownerPassword)
	wantBody(t, owner.do("GET", "/vhosts", nil).Body.String(), wantCertPills...)
}

func TestDeleteFromTheOwnerPageReturnsThere(t *testing.T) {
	h, b := certsHarness(t)
	h.agent.on("vhost.delete", func(*api.Actor, string, json.RawMessage) (any, error) {
		return api.JobResult{JobID: "0123456789abcdef0123456789abcdef"}, nil
	})
	rec := b.do("POST", "/vhosts/v00001/delete", url.Values{"next": {"/admin/owners/3"}, "confirm": {"shop.example.com"}})
	wantRedirect(t, rec, "/jobs/0123456789abcdef0123456789abcdef?next="+url.QueryEscape("/admin/owners/3"))
}

func TestNoManageForADisabledOwnersVhosts(t *testing.T) {
	h, b := certsHarness(t)
	h.agent.on("owner.list", func(*api.Actor, string, json.RawMessage) (any, error) {
		return []ops.OwnerView{{ID: 3, Name: "Acme Ltd", Disabled: true}, {ID: 4, Name: "Blue Fox"}}, nil
	})
	body := b.do("GET", "/vhosts", nil).Body.String()
	if strings.Contains(body, `action="/admin/owners/3/impersonate"`) || !strings.Contains(body, `action="/admin/owners/4/impersonate"`) {
		t.Error("the vhosts list offers to act as a disabled owner, or not as an enabled one")
	}
}
