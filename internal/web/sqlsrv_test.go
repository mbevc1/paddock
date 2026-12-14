package web

import (
	"encoding/json"
	"net/url"
	"strings"
	"testing"

	"github.com/mbevc1/paddock/internal/agent/ops"
	"github.com/mbevc1/paddock/internal/api"
)

func TestPHPPageTurnsSQLSrvOn(t *testing.T) {
	h, admin := adminOverviewHarness(t)
	h.agent.on("php.version.list", func(*api.Actor, string, json.RawMessage) (any, error) { return []string{"8.3", "8.4"}, nil })
	view := ops.SQLSrvView{EULA: "https://aka.ms/odbc18eula", Versions: map[string]bool{"8.3": false, "8.4": false}}
	h.agent.on("php.sqlsrv.get", func(*api.Actor, string, json.RawMessage) (any, error) { return view, nil })
	var sent []string
	h.agent.on("php.sqlsrv.set", func(_ *api.Actor, _ string, raw json.RawMessage) (any, error) {
		sent = append(sent, string(raw))
		return api.JobResult{JobID: "j1"}, nil
	})

	page := admin.do("GET", "/admin/php", nil).Body.String()
	wantBody(t, page, `<a href="https://aka.ms/odbc18eula"`, `<input type="checkbox" name="accept_eula" required>`, `action="/admin/php/sqlsrv"`)

	rec := admin.do("POST", "/admin/php/sqlsrv", url.Values{"enabled": {"on"}})
	if rec.Code != 303 || !strings.Contains(rec.Header().Get("Location"), "error=") || len(sent) != 0 {
		t.Errorf("turning on without accepting the license: %d %s, agent got %v", rec.Code, rec.Header().Get("Location"), sent)
	}
	admin.do("POST", "/admin/php/sqlsrv", url.Values{"enabled": {"on"}, "accept_eula": {"on"}})
	admin.do("POST", "/admin/php/sqlsrv", url.Values{"enabled": {"off"}})
	if want := []string{`{"enabled":true,"accept_eula":true}`, `{"enabled":false}`}; strings.Join(sent, " ") != strings.Join(want, " ") {
		t.Errorf("agent got %v, want %v", sent, want)
	}

	view = ops.SQLSrvView{Enabled: true, EULA: "https://aka.ms/odbc18eula", Versions: map[string]bool{"8.3": true, "8.4": false}}
	page = admin.do("GET", "/admin/php", nil).Body.String()
	wantBody(t, page, `PHP 8.3 <span class="badge active">sqlsrv</span>`, `PHP 8.4 <span class="badge warn" title="Remi has no sqlsrv package for this version">not available</span>`,
		`<div class="buttons">`, `<button type="submit" class="danger">Turn off</button>`, `<button type="submit" class="secondary">Retry missing versions</button>`)
	if strings.Contains(page, `name="accept_eula" required`) {
		t.Error("the license checkbox shows while support is on")
	}

	view.Versions["8.4"] = true
	page = admin.do("GET", "/admin/php", nil).Body.String()
	wantBody(t, page, `<button type="submit" class="danger">Turn off</button>`)
	if strings.Contains(page, "Retry missing versions") {
		t.Error("Retry shows while every version has sqlsrv")
	}
}

func TestVhostPageShowsSQLSrv(t *testing.T) {
	h, b := vhostBrowser(t)
	if strings.Contains(b.do("GET", "/vhosts/v00006", nil).Body.String(), "pdo_sqlsrv") {
		t.Error("a vhost without SQL Server support mentions it")
	}
	h.agent.on("vhost.get", func(*api.Actor, string, json.RawMessage) (any, error) {
		return ops.VhostDetail{VhostView: ops.VhostView{ID: "v00006", OwnerID: 3, PHPVersion: "8.4", Status: "active", Primary: "shop.example.com"},
			Databases: []string{}, DBUsers: []ops.DBUserView{}, SQLSrv: true}, nil
	})
	wantBody(t, b.do("GET", "/vhosts/v00006", nil).Body.String(), "<p>SQL Server: PHP 8.4 here has <code>sqlsrv</code> and <code>pdo_sqlsrv</code>")
}
