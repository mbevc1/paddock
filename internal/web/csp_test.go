package web

import (
	"encoding/json"
	"io/fs"
	"regexp"
	"testing"

	"github.com/mbevc1/paddock/internal/agent/ops"
	"github.com/mbevc1/paddock/internal/api"
	"github.com/mbevc1/paddock/internal/web/store"
)

// The panel's Content-Security-Policy falls back to style-src 'self', so browsers ignore
// style attributes in its pages.
func TestTemplatesHaveNoStyleAttributes(t *testing.T) {
	style := regexp.MustCompile(`(?i)<[^>]*\sstyle=`)
	err := fs.WalkDir(templateFiles, "templates", func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		body, err := templateFiles.ReadFile(path)
		if err != nil {
			return err
		}
		for _, m := range style.FindAll(body, -1) {
			t.Errorf("%s: %s", path, m)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

func TestOwnerDashboardDiskBar(t *testing.T) {
	h := newHarness(t)
	h.user("alice", store.RoleOwner, 3)
	h.agent.on("vhost.list", func(*api.Actor, string, json.RawMessage) (any, error) { return []ops.VhostView{}, nil })
	h.agent.on("owner.get", func(*api.Actor, string, json.RawMessage) (any, error) { return ops.OwnerView{ID: 3}, nil })
	h.agent.on("usage.get", func(*api.Actor, string, json.RawMessage) (any, error) {
		return ops.OwnerUsage{TotalBytes: 300 << 20, LimitBytes: 1000 << 20}, nil
	})
	b := h.browser()
	b.login("alice", ownerPassword)
	wantBody(t, b.do("GET", "/dashboard", nil).Body.String(),
		`<progress class="meter" max="100" value="30" title="30% used">30%</progress>`)
}
