package web

import (
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"slices"
	"strings"
	"testing"

	"github.com/mbevc1/paddock/internal/agent/ops"
	"github.com/mbevc1/paddock/internal/api"
	"github.com/mbevc1/paddock/internal/web/store"
)

func TestOwnersPageFinds(t *testing.T) {
	h, b := adminOverviewHarness(t)
	h.user("alice", store.RoleOwner, 3)
	h.user("bob", store.RoleOwner, 4)
	find := func(query string) []string {
		t.Helper()
		body := b.do("GET", "/admin/owners?"+query, nil).Body.String()
		var got []string
		for _, id := range []string{"3", "4"} {
			if strings.Contains(body, `<a class="name" href="/admin/owners/`+id+`">`) {
				got = append(got, id)
			}
		}
		return got
	}
	for query, want := range map[string][]string{
		"":                {"3", "4"},
		"q=ACME":          {"3"},
		"q=blue+fox":      {"4"},
		"q=bob":           {"4"},
		"q=+alice+":       {"3"},
		"q=nothing-here":  nil,
		"q=&page=7":       {"3", "4"},
		"q=fox&page=-1":   {"4"},
		"q=ltd&page=word": {"3"},
	} {
		if got := find(query); !slices.Equal(got, want) {
			t.Errorf("%q finds %q, want %q", query, got, want)
		}
	}
	body := b.do("GET", "/admin/owners?q=fox", nil).Body.String()
	wantBody(t, body, `<form method="get" action="/admin/owners" class="grid list-filter find-only" role="search" data-filter>`,
		`<input type="search" name="q" value="fox" maxlength="200" autocomplete="off" placeholder="name or username">`,
		`<a class="button secondary" href="/admin/owners">Clear</a>`, "1 owner matches.")
	if body := b.do("GET", "/admin/owners?q=nothing-here", nil).Body.String(); !strings.Contains(body, "No owners match.") {
		t.Error("an empty search does not say nothing matched")
	}
}

func TestOwnersPagePages(t *testing.T) {
	h, b := adminOverviewHarness(t)
	h.agent.on("owner.list", func(*api.Actor, string, json.RawMessage) (any, error) {
		var list []ops.OwnerView
		for i := 1; i <= 120; i++ {
			list = append(list, ops.OwnerView{ID: int64(i), Name: fmt.Sprintf("Owner %d", i)})
		}
		return list, nil
	})
	body := b.do("GET", "/admin/owners?q=owner&page=3", nil).Body.String()
	if !strings.Contains(body, `href="/admin/owners/101">`) || strings.Contains(body, `href="/admin/owners/100">`) || !strings.Contains(body, `href="/admin/owners/120">`) {
		t.Error("page 3 does not hold owners 101 to 120")
	}
	wantBody(t, body, `<nav class="pager" aria-label="Owner pages">`, `value="3" aria-label="Page number"> of 3</label>`,
		`<span class="muted">120 owners</span>`, `<a class="step" href="/admin/owners?page=2&amp;q=owner" rel="prev" title="Previous">`,
		`<input type="hidden" name="q" value="owner">`)

	wantBody(t, body, `<input type="hidden" name="next" value="/admin/owners?page=3&amp;q=owner">`)
	h.agent.on("owner.disable", func(*api.Actor, string, json.RawMessage) (any, error) { return nil, nil })
	wantRedirect(t, b.do("POST", "/admin/owners/101/disable", url.Values{"next": {"/admin/owners?page=3&q=owner"}}), "/admin/owners?page=3&q=owner&flash=")
}

func TestOwnersPageWithNoOwners(t *testing.T) {
	h, b := adminOverviewHarness(t)
	h.agent.on("owner.list", func(*api.Actor, string, json.RawMessage) (any, error) { return []ops.OwnerView{}, nil })
	body := b.do("GET", "/admin/owners", nil).Body.String()
	wantBody(t, body, "No owners yet.")
	if strings.Contains(body, `role="search"`) {
		t.Error("the owners page offers a search with no owners to find")
	}
}

func TestAdminsPageFindsAndPages(t *testing.T) {
	h, b := adminOverviewHarness(t)
	ctx := context.Background()
	for i := 1; i <= 60; i++ {
		if _, err := h.store.CreateUser(ctx, fmt.Sprintf("ops%02d", i), store.RoleAdmin, 0, "x"); err != nil {
			t.Fatal(err)
		}
	}
	h.user("alice", store.RoleOwner, 3)

	body := b.do("GET", "/admin/admins?page=2", nil).Body.String()
	wantBody(t, body, `<nav class="pager" aria-label="Admin pages">`, `value="2" aria-label="Page number"> of 2</label>`, `<span class="muted">61 admins</span>`)
	if !strings.Contains(body, "<td>ops60</td>") || strings.Contains(body, "<td>ops49</td>") {
		t.Error("page 2 does not hold the admins after the first 50")
	}

	body = b.do("GET", "/admin/admins?q=OPS0", nil).Body.String()
	wantBody(t, body, `<form method="get" action="/admin/admins" class="grid list-filter find-only" role="search" data-filter>`,
		`<input type="search" name="q" value="OPS0" maxlength="200" autocomplete="off" placeholder="username">`, "9 admins match.", "<td>ops09</td>")
	if strings.Contains(body, "<td>ops10</td>") || strings.Contains(body, "<td>root-admin") {
		t.Error("the admin search shows admins that do not match")
	}
	if body := b.do("GET", "/admin/admins?q=alice", nil).Body.String(); !strings.Contains(body, "No admins match.") {
		t.Error("an admin search finds an owner's user")
	}
}

func TestOwnersPageFindsIgnoringUnicodeCase(t *testing.T) {
	h, b := adminOverviewHarness(t)
	h.agent.on("owner.list", func(*api.Actor, string, json.RawMessage) (any, error) {
		return []ops.OwnerView{{ID: 3, Name: "Acme Ltd"}, {ID: 5, Name: "Čebelarstvo Žužek"}}, nil
	})
	for _, q := range []string{"čEBEL", "ŽUŽEK", "čebelarstvo žužek"} {
		body := b.do("GET", "/admin/owners?q="+url.QueryEscape(q), nil).Body.String()
		if !strings.Contains(body, `href="/admin/owners/5">`) || strings.Contains(body, `href="/admin/owners/3">`) {
			t.Errorf("%q does not find only the owner named Čebelarstvo Žužek", q)
		}
	}
}

func TestCreatedOwnerIsOnTheListShown(t *testing.T) {
	h, b := adminOverviewHarness(t)
	h.agent.on("owner.create", func(*api.Actor, string, json.RawMessage) (any, error) { return ops.OwnerCreated{OwnerID: 121}, nil })
	h.agent.on("owner.list", func(*api.Actor, string, json.RawMessage) (any, error) {
		var list []ops.OwnerView
		for i := 1; i <= 121; i++ {
			list = append(list, ops.OwnerView{ID: int64(i), Name: fmt.Sprintf("Owner %d", i)})
		}
		return list, nil
	})
	body := b.do("POST", "/admin/owners", url.Values{"name": {"Owner 121"}, "username": {"carol"}}).Body.String()
	wantBody(t, body, "Owner created.", `href="/admin/owners/121">`, `value="3" aria-label="Page number"> of 3</label>`)
}
