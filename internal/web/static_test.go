package web

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"strings"
	"testing"
)

// The panel embeds a copy of the project icon, since go:embed cannot reach docs/.
func TestLogoIsServedAndMatchesTheProjectIcon(t *testing.T) {
	h := newHarness(t)
	rec := h.browser().do("GET", "/static/logo.svg", nil)
	if rec.Code != 200 || !strings.HasPrefix(rec.Header().Get("Content-Type"), "image/svg+xml") {
		t.Fatalf("GET /static/logo.svg = %d, %q", rec.Code, rec.Header().Get("Content-Type"))
	}
	want, err := os.ReadFile("../../docs/assets/logo/paddock-icon-small.svg")
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(rec.Body.Bytes(), want) {
		t.Error("internal/web/static/logo.svg differs from docs/assets/logo/paddock-icon-small.svg")
	}
}

func TestStaticFilesAreVersioned(t *testing.T) {
	h := newHarness(t)
	b := h.browser()
	page := b.do("GET", "/login", nil).Body.String()
	for _, name := range []string{"app.css", "app.js", "htmx.min.js", "logo.svg"} {
		url := staticURL(name)
		if !strings.Contains(page, `"`+url+`"`) {
			t.Errorf("the login page does not link %s", url)
		}
		rec := b.do("GET", url, nil)
		if rec.Code != 200 || rec.Header().Get("Cache-Control") != "public, max-age=31536000, immutable" {
			t.Errorf("GET %s = %d, Cache-Control %q", url, rec.Code, rec.Header().Get("Cache-Control"))
		}
	}
	if got := b.do("GET", "/static/app.css", nil).Header().Get("Cache-Control"); got != "public, max-age=3600" {
		t.Errorf("an unversioned static file is cached as %q", got)
	}
	css, err := staticFiles.ReadFile("static/app.css")
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(css)
	if want := "/static/app.css?v=" + hex.EncodeToString(sum[:6]); staticURL("app.css") != want {
		t.Errorf("staticURL(app.css) = %q, want %q", staticURL("app.css"), want)
	}
}
