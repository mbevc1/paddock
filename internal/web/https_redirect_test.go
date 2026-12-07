package web

import (
	"encoding/json"
	"net/url"
	"strings"
	"testing"

	"github.com/mbevc1/paddock/internal/agent/ops"
	"github.com/mbevc1/paddock/internal/api"
)

func TestVhostPageShowsHTTPSRedirect(t *testing.T) {
	h, b := vhostBrowser(t)
	detail := func(on bool) string {
		h.agent.on("vhost.get", func(*api.Actor, string, json.RawMessage) (any, error) {
			return ops.VhostDetail{VhostView: ops.VhostView{ID: "v00006", OwnerID: 3, PHPVersion: "8.4", Status: "active", Primary: "shop.example.com"},
				Databases: []string{}, DBUsers: []ops.DBUserView{}, HTTPSRedirect: on}, nil
		})
		return b.do("GET", "/vhosts/v00006", nil).Body.String()
	}
	form := `<form method="post" action="/vhosts/v00006/https-redirect" class="inline">`
	if body := detail(true); !strings.Contains(body, form) || !strings.Contains(body, `<input type="checkbox" name="enabled" checked> HTTPS redirect</label>`) {
		t.Error("a redirecting site's checkbox is not checked")
	}
	if body := detail(false); !strings.Contains(body, `<input type="checkbox" name="enabled"> HTTPS redirect</label>`) {
		t.Error("a site answering plain HTTP has its checkbox checked")
	}

	h.agent.on("vhost.get", func(*api.Actor, string, json.RawMessage) (any, error) { return redirectDetail(), nil })
	if body := b.do("GET", "/vhosts/v00001", nil).Body.String(); strings.Contains(body, "https-redirect") {
		t.Error("a redirect vhost offers the HTTPS redirect")
	}
}

func TestSetHTTPSRedirect(t *testing.T) {
	h, b := vhostBrowser(t)
	var got ops.VhostHTTPSRedirectArgs
	h.agent.on("vhost.https_redirect.set", func(_ *api.Actor, _ string, args json.RawMessage) (any, error) {
		got = ops.VhostHTTPSRedirectArgs{}
		return nil, json.Unmarshal(args, &got)
	})
	wantRedirect(t, b.do("POST", "/vhosts/v00006/https-redirect", url.Values{}), "/vhosts/v00006?flash=The+site+now+answers+plain+HTTP.")
	if got != (ops.VhostHTTPSRedirectArgs{VhostID: "v00006"}) {
		t.Errorf("unchecked: args = %+v", got)
	}
	wantRedirect(t, b.do("POST", "/vhosts/v00006/https-redirect", url.Values{"enabled": {"on"}}), "/vhosts/v00006?flash=Plain-HTTP+visitors+now+go+to+HTTPS.")
	if got != (ops.VhostHTTPSRedirectArgs{VhostID: "v00006", Enabled: true}) {
		t.Errorf("checked: args = %+v", got)
	}

	h.agent.on("vhost.https_redirect.set", func(*api.Actor, string, json.RawMessage) (any, error) {
		return nil, api.Errorf(api.CodeConflict, "vhost v00006 is disabled")
	})
	wantRedirect(t, b.do("POST", "/vhosts/v00006/https-redirect", url.Values{}), "/vhosts/v00006?error=vhost+v00006+is+disabled")
}
