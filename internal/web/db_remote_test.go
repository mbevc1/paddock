package web

import (
	"encoding/json"
	"net/url"
	"strings"
	"testing"

	"github.com/mbevc1/paddock/internal/agent/ops"
	"github.com/mbevc1/paddock/internal/api"
	"github.com/mbevc1/paddock/internal/state"
)

func TestDBUserRemoteSwitch(t *testing.T) {
	detail := func(*api.Actor, string, json.RawMessage) (any, error) {
		return ops.VhostDetail{VhostView: ops.VhostView{ID: "v00006", OwnerID: 3, PHPVersion: "8.4", Status: "active", Primary: "shop.example.com"},
			Databases: []string{"v00006_shop"}, DBUsers: []ops.DBUserView{{Name: "v00006_app", Grants: "all", Remote: true}, {Name: "v00006_report", Grants: "read"}}}, nil
	}

	h, owner := vhostBrowser(t)
	h.agent.on("vhost.get", detail)
	body := owner.do("GET", "/vhosts/v00006", nil).Body.String()
	wantBody(t, body, `<code>v00006_app</code> <span class="badge">all</span> <span class="badge active" title="Can also sign in from the database server's listen networks">remote</span>`)
	if strings.Contains(body, "/dbusers/app/remote") {
		t.Error("an owner is offered the remote access switch")
	}
	wantBody(t, body, `<p class="muted">New DB users sign in from this server only; an admin can allow remote access.</p>`)
	var asked []ops.DBUserRemoteArgs
	record := func(_ *api.Actor, _ string, raw json.RawMessage) (any, error) {
		var a ops.DBUserRemoteArgs
		if err := json.Unmarshal(raw, &a); err != nil {
			return nil, err
		}
		asked = append(asked, a)
		return nil, nil
	}
	h.agent.on("dbuser.remote.set", record)
	if rec := owner.do("POST", "/vhosts/v00006/dbusers/report/remote", url.Values{"remote": {"on"}}); rec.Code == 303 && !strings.Contains(rec.Header().Get("Location"), "error=") {
		t.Errorf("an owner's request went to %q", rec.Header().Get("Location"))
	}

	h, admin := adminOverviewHarness(t)
	h.agent.on("vhost.get", detail)
	h.agent.on("php.version.list", func(*api.Actor, string, json.RawMessage) (any, error) { return []string{"8.4"}, nil })
	h.agent.on("host.ssh.keys", func(*api.Actor, string, json.RawMessage) (any, error) { return []ops.HostKeyView{}, nil })
	h.agent.on("dbuser.remote.set", record)
	listen := []state.DBListenAddress{{Address: "10.8.0.5", Networks: []string{"10.8.0.0/24"}, Disabled: true}}
	h.agent.on("db.listen.get", func(*api.Actor, string, json.RawMessage) (any, error) { return ops.DBListenView{Addresses: listen}, nil })
	body = admin.do("GET", "/vhosts/v00006", nil).Body.String()
	wantBody(t, body, `New DB users sign in from this server only. Allow remote lets one also sign in from the database server's <a href="/admin/database">listen networks</a>. No listen address is enabled yet`)
	listen[0].Disabled = false
	if strings.Contains(admin.do("GET", "/vhosts/v00006", nil).Body.String(), "No listen address is enabled yet") {
		t.Error("the hint says no listen address is enabled while one is")
	}
	wantBody(t, body, `action="/vhosts/v00006/dbusers/app/remote"`, `name="remote" value="off" class="secondary small">Remote off</button>`,
		`action="/vhosts/v00006/dbusers/report/remote"`, `name="remote" value="on" class="secondary small">Allow remote</button>`)
	for _, form := range []url.Values{{"remote": {"on"}}, {"remote": {"off"}}} {
		path := "/vhosts/v00006/dbusers/report/remote"
		if rec := admin.do("POST", path, form); !strings.HasPrefix(rec.Header().Get("Location"), "/vhosts/v00006?flash=") {
			t.Errorf("%v went to %q", form, rec.Header().Get("Location"))
		}
	}
	want := []ops.DBUserRemoteArgs{{VhostID: "v00006", Suffix: "report", Remote: true}, {VhostID: "v00006", Suffix: "report"}}
	if len(asked) != 2 || asked[0] != want[0] || asked[1] != want[1] {
		t.Errorf("the agent got %+v, want %+v", asked, want)
	}
}
