package web

import (
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/mbevc1/paddock/internal/api"
)

var errNoAgent = errors.New("dial unix /run/paddock/agent.sock: connect: connection refused")

func TestAdminDashboardShowsPaddockAndTheAgent(t *testing.T) {
	_, b := adminOverviewHarness(t)
	wantBody(t, b.do("GET", "/dashboard", nil).Body.String(),
		`<a class="tile" href="/admin/status"><span class="tile-label">Paddock</span><span class="tile-text">`+Version+` <span class="badge active">agent reachable</span></span></a>`)
}

func TestAdminDashboardWithTheAgentDown(t *testing.T) {
	h, b := adminOverviewHarness(t)
	h.agent.down = errNoAgent
	rec := b.do("GET", "/dashboard", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want the dashboard", rec.Code)
	}
	body := rec.Body.String()
	wantBody(t, body, "The agent is not answering",
		`<a class="tile alert" href="/admin/status"><span class="tile-label">Paddock</span><span class="tile-text">`+Version+` <span class="badge failed">agent not reachable</span></span></a>`)
	for _, unwanted := range []string{`<h2>Vhosts</h2>`, `<h2>Needs attention</h2>`, "Unlock admin actions"} {
		if strings.Contains(body, unwanted) {
			t.Errorf("a dashboard without the agent shows %q", unwanted)
		}
	}
}

func TestStatusPageWithTheAgentDown(t *testing.T) {
	h, b := adminOverviewHarness(t)
	h.agent.down = errNoAgent
	rec := b.do("GET", "/admin/status", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want the status page", rec.Code)
	}
	wantBody(t, rec.Body.String(), "The agent is not answering", `<span class="badge failed">agent not reachable</span>`,
		"The agent could not report vhost health.")
}

func TestAnAgentErrorIsNotTheAgentDown(t *testing.T) {
	h, b := adminOverviewHarness(t)
	h.agent.on("vhost.list", func(*api.Actor, string, json.RawMessage) (any, error) {
		return nil, api.Errorf(api.CodeInternal, "boom")
	})
	if body := b.do("GET", "/dashboard", nil).Body.String(); strings.Contains(body, "The agent is not answering") {
		t.Error("an agent that answers with an error is shown as down")
	}
}

func TestStatusPageWhenTheAgentAnswersWithAnError(t *testing.T) {
	h, b := adminOverviewHarness(t)
	h.agent.on("php.version.list", func(*api.Actor, string, json.RawMessage) (any, error) {
		return nil, api.Errorf(api.CodeInternal, "boom")
	})
	if body := b.do("GET", "/admin/status", nil).Body.String(); strings.Contains(body, "The agent is not answering") {
		t.Error("an agent that answers with an error is shown as down")
	}
}

func TestPaddockTileShowsTheBuildOnHover(t *testing.T) {
	saved := Build
	t.Cleanup(func() { Build = saved })
	Build = api.Build{Version: "0.32.2", Commit: "0ad5c3f9ec58bb2fa1c8ea7fa415d86b5387d6dc",
		Time: time.Date(2026, 12, 10, 17, 19, 7, 0, time.UTC), Go: "go1.27.5", Platform: "linux/amd64"}
	_, b := adminOverviewHarness(t)
	body := b.do("GET", "/dashboard", nil).Body.String()
	wantBody(t, body, `<span class="tile-label">Paddock</span><span class="tile-text" title="Built from commit 0ad5c3f of 2026-12-10 17:19 UTC with go1.27.5 for linux/amd64">`+Version+` <span class="badge active">agent reachable</span></span></a>`)
	if strings.Contains(body, "tile-text muted") {
		t.Error("the Paddock tile shows the build as text")
	}

	Build.Modified = true
	wantBody(t, b.do("GET", "/dashboard", nil).Body.String(), `title="Built from commit 0ad5c3f, modified, of 2026-12-10 17:19 UTC with go1.27.5 for linux/amd64"`)

	Build = api.Build{Version: "dev", Go: "go1.27.5", Platform: "linux/amd64"}
	wantBody(t, b.do("GET", "/dashboard", nil).Body.String(), `<span class="tile-text" title="Built with go1.27.5 for linux/amd64">`+Version+` `)
}

func TestStatusPagePaddockTileMatchesTheDashboard(t *testing.T) {
	saved := Build
	t.Cleanup(func() { Build = saved })
	Build = api.Build{Version: "0.33.1", Go: "go1.27.5", Platform: "linux/amd64"}
	h, b := adminOverviewHarness(t)
	tile := `<div class="tile"><span class="tile-label">Paddock</span><span class="tile-text" title="Built with go1.27.5 for linux/amd64">` + Version + ` <span class="badge active">agent reachable</span></span></div>`
	body := b.do("GET", "/admin/status", nil).Body.String()
	wantBody(t, body, tile)
	if strings.Contains(body, `<span class="tile-label">Agent</span>`) {
		t.Error("the status page still has a separate Agent tile")
	}

	// An agent that answers with an error is reachable.
	h.agent.on("php.version.list", func(*api.Actor, string, json.RawMessage) (any, error) {
		return nil, api.Errorf(api.CodeInternal, "boom")
	})
	wantBody(t, b.do("GET", "/admin/status", nil).Body.String(), tile)

	h.agent.down = errNoAgent
	wantBody(t, b.do("GET", "/admin/status", nil).Body.String(),
		`<div class="tile alert"><span class="tile-label">Paddock</span><span class="tile-text" title="Built with go1.27.5 for linux/amd64">`+Version+` <span class="badge failed">agent not reachable</span></span></div>`)
}
