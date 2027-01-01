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
	if !strings.Contains(body, `<a href="/vhosts/v00051?tab=databases">`) || strings.Contains(body, `<a href="/vhosts/v00050?tab=databases">`) || strings.Contains(body, `<a href="/vhosts/v00101?tab=databases">`) {
		t.Error("page 2 does not hold vhosts 51 to 100")
	}
	wantBody(t, body, `<section class="flush" id="vhosts">`, `<nav class="pager" aria-label="Vhost pages">`,
		`<a class="step" href="/admin/database?page=3#vhosts" rel="next" title="Next">`, `<form method="get" action="/admin/database#vhosts" class="inline page-jump">`)
	if strings.Contains(b.do("GET", "/admin/database?page=9", nil).Body.String(), `<a href="/vhosts/v00001?tab=databases">`) {
		t.Error("a page past the end does not show the last page")
	}
}

func TestStatusPageFinds(t *testing.T) {
	h, b := adminOverviewHarness(t)
	h.agent.on("server.health", func(*api.Actor, string, json.RawMessage) (any, error) {
		return []ops.VhostHealth{
			{ID: "v00001", OwnerID: 3, Primary: "shop.example.com", Status: "active", Backend: ops.UnitActive, FPM: ops.UnitInactive},
			{ID: "v00002", OwnerID: 4, Primary: "blog.example.org", Status: "active", Backend: ops.UnitActive, FPM: ops.UnitActive},
			{ID: "v00003", OwnerID: 4, Primary: "xn--caf-dma.example", Status: "active", Backend: ops.UnitActive, FPM: ops.UnitInactive},
		}, nil
	})
	find := func(query string) []string {
		t.Helper()
		body := b.do("GET", "/admin/status?"+query, nil).Body.String()
		var got []string
		for _, id := range []string{"v00001", "v00002", "v00003"} {
			if strings.Contains(body, `<a href="/vhosts/`+id+`">`) {
				got = append(got, id)
			}
		}
		return got
	}
	for query, want := range map[string][]string{
		"q=SHOP":           {"v00001"},
		"q=v00002":         {"v00002"},
		"q=blue+fox":       {"v00002", "v00003"},
		"q=café":           {"v00003"},
		"q=fox&problems=1": {"v00003"},
		"q=nothing-here":   nil,
		"q=+&problems=1":   {"v00001", "v00003"},
	} {
		if got := find(query); strings.Join(got, ",") != strings.Join(want, ",") {
			t.Errorf("%q finds %q, want %q", query, got, want)
		}
	}
	body := b.do("GET", "/admin/status?q=fox&problems=1", nil).Body.String()
	wantBody(t, body, `<form method="get" action="/admin/status" class="grid list-filter" role="search" data-filter>`,
		`<input type="search" name="q" value="fox" maxlength="200" autocomplete="off" placeholder="domain, vhost ID or owner">`,
		`<input type="hidden" name="problems" value="1">`, `<a class="button secondary" href="/admin/status?problems=1">Clear</a>`,
		`<span class="tile-label">Problems</span><span class="tile-value">2</span>`, "1 vhost matches.")
	wantBody(t, b.do("GET", "/admin/status?q=nothing-here", nil).Body.String(), "No vhosts match.")
}

func TestDatabasePageFinds(t *testing.T) {
	st := ops.DBServerStatus{Version: "10.11.10", Service: ops.UnitActive, Reachable: true, Vhosts: []ops.DBVhostLoad{
		{VhostID: "v00001", Primary: "shop.example.com", Owner: "Acme Ltd"},
		{VhostID: "v00002", Primary: "blog.example.org", Owner: "Blue Fox"},
	}}
	_, b := databaseHarness(t, st, []string{})
	body := b.do("GET", "/admin/database?q=fox", nil).Body.String()
	if !strings.Contains(body, `<a href="/vhosts/v00002?tab=databases">`) || strings.Contains(body, `<a href="/vhosts/v00001?tab=databases">`) {
		t.Error("the database page's search does not find only Blue Fox's vhost")
	}
	wantBody(t, body, `<form method="get" action="/admin/database#vhosts" class="grid list-filter" role="search" data-filter>`,
		`<input type="search" name="q" value="fox" maxlength="200" autocomplete="off" placeholder="domain, vhost ID or owner">`,
		`<a class="button secondary" href="/admin/database#vhosts">Clear</a>`, "1 vhost matches.")
	wantBody(t, b.do("GET", "/admin/database?q=nothing-here", nil).Body.String(), "No vhosts match.")
}

func TestStatusPageFiltersByOwner(t *testing.T) {
	h, b := adminOverviewHarness(t)
	h.agent.on("server.health", func(*api.Actor, string, json.RawMessage) (any, error) {
		return []ops.VhostHealth{
			{ID: "v00001", OwnerID: 3, Primary: "shop.example.com", Status: "active", Backend: ops.UnitActive, FPM: ops.UnitInactive},
			{ID: "v00002", OwnerID: 4, Primary: "blog.example.org", Status: "active", Backend: ops.UnitActive, FPM: ops.UnitActive},
			{ID: "v00003", OwnerID: 4, Primary: "news.example.org", Status: "active", Backend: ops.UnitActive, FPM: ops.UnitInactive},
		}, nil
	})
	find := func(query string) []string {
		t.Helper()
		body := b.do("GET", "/admin/status?"+query, nil).Body.String()
		var got []string
		for _, id := range []string{"v00001", "v00002", "v00003"} {
			if strings.Contains(body, `<a href="/vhosts/`+id+`">`) {
				got = append(got, id)
			}
		}
		return got
	}
	for query, want := range map[string][]string{
		"owner=4":            {"v00002", "v00003"},
		"owner=4&problems=1": {"v00003"},
		"owner=4&q=blog":     {"v00002"},
		"owner=99":           {"v00001", "v00002", "v00003"},
		"owner=x":            {"v00001", "v00002", "v00003"},
	} {
		if got := find(query); strings.Join(got, ",") != strings.Join(want, ",") {
			t.Errorf("%q finds %q, want %q", query, got, want)
		}
	}
	body := b.do("GET", "/admin/status?owner=4&problems=1", nil).Body.String()
	wantBody(t, body, `<form method="get" action="/admin/status" class="grid list-filter" role="search" data-filter>`,
		`<option value="4" selected>Blue Fox</option>`, `<option value="3">Acme Ltd</option>`,
		`<a class="button secondary" href="/admin/status?problems=1">Clear</a>`, `<span class="tile-label">Problems</span><span class="tile-value">2</span>`)
}

func TestDatabasePageFiltersByOwner(t *testing.T) {
	st := ops.DBServerStatus{Version: "10.11.10", Service: ops.UnitActive, Reachable: true, Vhosts: []ops.DBVhostLoad{
		{VhostID: "v00001", Primary: "shop.example.com", OwnerID: 3, Owner: "Acme Ltd"},
		{VhostID: "v00002", Primary: "blog.example.org", OwnerID: 4, Owner: "Blue Fox"},
	}}
	_, b := databaseHarness(t, st, []string{})
	body := b.do("GET", "/admin/database?owner=4", nil).Body.String()
	if !strings.Contains(body, `<a href="/vhosts/v00002?tab=databases">`) || strings.Contains(body, `<a href="/vhosts/v00001?tab=databases">`) {
		t.Error("the database page's owner filter does not show only Blue Fox's vhost")
	}
	wantBody(t, body, `<option value="4" selected>Blue Fox</option>`, `<option value="3">Acme Ltd</option>`,
		`<a class="button secondary" href="/admin/database#vhosts">Clear</a>`)
}
