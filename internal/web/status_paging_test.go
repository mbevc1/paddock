package web

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/mbevc1/paddock/internal/agent/ops"
	"github.com/mbevc1/paddock/internal/api"
)

func TestStatusPagePages(t *testing.T) {
	h, b := adminOverviewHarness(t)
	h.agent.on("server.health", func(*api.Actor, string, json.RawMessage) (any, error) {
		var list []ops.VhostHealth
		for i := 1; i <= 120; i++ {
			v := ops.VhostHealth{ID: fmt.Sprintf("v%05d", i), OwnerID: 3, Primary: fmt.Sprintf("site%d.example.com", i), Status: "active",
				Backend: ops.UnitActive, FPM: ops.UnitActive, Cert: ops.CertStatus{Source: "acme"}}
			if i%2 == 0 {
				v.FPM = ops.UnitInactive
			}
			list = append(list, v)
		}
		return list, nil
	})
	body := b.do("GET", "/admin/status?page=3", nil).Body.String()
	if !strings.Contains(body, `<a href="/vhosts/v00101">`) || strings.Contains(body, `<a href="/vhosts/v00100">`) || !strings.Contains(body, `<a href="/vhosts/v00120">`) {
		t.Error("page 3 does not hold vhosts 101 to 120")
	}
	wantBody(t, body, `<nav class="pager" aria-label="Vhost pages">`, `value="3" aria-label="Page number"> of 3</label>`,
		`<span class="muted">120 vhosts</span>`, `<span class="tile-label">Problems</span><span class="tile-value">60</span>`)

	body = b.do("GET", "/admin/status?problems=1&page=2", nil).Body.String()
	if !strings.Contains(body, `<a href="/vhosts/v00102">`) || strings.Contains(body, `<a href="/vhosts/v00101">`) || strings.Contains(body, `<a href="/vhosts/v00100">`) {
		t.Error("page 2 of the problems does not start at vhost 102")
	}
	wantBody(t, body, `value="2" aria-label="Page number"> of 2</label>`, `<a class="step" href="/admin/status?problems=1" rel="prev" title="Previous">`,
		`<input type="hidden" name="problems" value="1">`, "Showing vhosts with a problem.")
	if strings.Contains(b.do("GET", "/admin/status?problems=certs", nil).Body.String(), `class="pager"`) {
		t.Error("a single page shows a pager")
	}
}

func TestDatabasePagePages(t *testing.T) {
	st := ops.DBServerStatus{Version: "10.11.10", Service: ops.UnitActive, Reachable: true}
	for i := 1; i <= 120; i++ {
		st.Vhosts = append(st.Vhosts, ops.DBVhostLoad{VhostID: fmt.Sprintf("v%05d", i), Primary: fmt.Sprintf("site%d.example.com", i), Owner: "Acme Ltd"})
	}
	_, b := databaseHarness(t, st, []string{})
	body := b.do("GET", "/admin/database?page=2", nil).Body.String()
	if !strings.Contains(body, `<a href="/vhosts/v00051">`) || strings.Contains(body, `<a href="/vhosts/v00050">`) || strings.Contains(body, `<a href="/vhosts/v00101">`) {
		t.Error("page 2 does not hold vhosts 51 to 100")
	}
	wantBody(t, body, `<section class="flush" id="vhosts">`, `<nav class="pager" aria-label="Vhost pages">`,
		`<a class="step" href="/admin/database?page=3#vhosts" rel="next" title="Next">`, `<form method="get" action="/admin/database#vhosts" class="inline page-jump">`)
	if strings.Contains(b.do("GET", "/admin/database?page=9", nil).Body.String(), `<a href="/vhosts/v00001">`) {
		t.Error("a page past the end does not show the last page")
	}
}
