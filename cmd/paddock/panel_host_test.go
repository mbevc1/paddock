package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestPanelHostFromWebEnv(t *testing.T) {
	dir := t.TempDir()
	write := func(name, body string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
		return p
	}
	for name, c := range map[string]struct {
		body, want string
		bad        bool
	}{
		"plain":   {body: "PADDOCK_HOSTNAME=Panel.Example.com\nPADDOCK_ACME_EMAIL=ops@example.com\n", want: "panel.example.com"},
		"quoted":  {body: "# set by bootstrap\nPADDOCK_ACME_EMAIL=x@example.com\nPADDOCK_HOSTNAME=\"panel.example.com\"\n", want: "panel.example.com"},
		"missing": {body: "PADDOCK_ACME_EMAIL=x@example.com\n", bad: true},
		"invalid": {body: "PADDOCK_HOSTNAME=not a host\n", bad: true},
	} {
		got, err := panelHostFrom(write(name, c.body))
		if got != c.want || (err != nil) != c.bad {
			t.Errorf("%s: %q, %v", name, got, err)
		}
	}
	if got, err := panelHostFrom(filepath.Join(dir, "absent")); got != "" || err == nil {
		t.Errorf("absent file: %q, %v", got, err)
	}
}
