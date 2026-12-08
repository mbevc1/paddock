package web

import (
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"testing"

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
	wantBody(t, rec.Body.String(), "The agent is not answering", `<span class="badge failed">not reachable</span>`,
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
