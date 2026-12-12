package render

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/mbevc1/paddock/internal/system"
)

// findPHP returns the php binary on PATH, or "".
func findPHP() string {
	for _, dir := range filepath.SplitList(os.Getenv("PATH")) {
		p := filepath.Join(dir, "php")
		if fi, err := os.Stat(p); err == nil && fi.Mode().IsRegular() && fi.Mode()&0o111 != 0 && filepath.IsAbs(p) {
			return filepath.Clean(p)
		}
	}
	return ""
}

// The sign-on script redeems a token only when the panel posted it, so a page elsewhere cannot
// sign a visitor into an account of the attacker's choosing.
func TestPMASignonChecksTheOrigin(t *testing.T) {
	php := findPHP()
	if php == "" {
		t.Skip("php is not installed")
	}
	site, err := NewPMASite("db.panel.example.com", "panel.example.com", "8.4")
	if err != nil {
		t.Fatal(err)
	}
	files, err := PMAFiles(site)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	script := filepath.Join(dir, "paddock-signon.php")
	if err := os.WriteFile(script, files[5].Data, 0o644); err != nil {
		t.Fatal(err)
	}
	token := strings.Repeat("a", 43)
	run := func(origin string) string {
		t.Helper()
		prelude := `$_SERVER['REQUEST_METHOD'] = 'POST'; $_POST['token'] = '` + token + `';`
		if origin != "" {
			prelude += ` $_SERVER['HTTP_ORIGIN'] = '` + origin + `';`
		}
		res, err := system.Exec{}.Run(context.Background(), []string{php, "-r", prelude + ` include '` + script + `';`}, system.Opts{})
		if err != nil {
			t.Fatalf("php: %v\n%s%s", err, res.Stdout, res.Stderr)
		}
		return string(res.Stdout) + string(res.Stderr)
	}
	for _, origin := range []string{"", "https://evil.example", "https://db.panel.example.com", "http://panel.example.com:8443", "https://panel.example.com.evil.example"} {
		if out := run(origin); !strings.Contains(out, "Open phpMyAdmin from the panel.") || strings.Contains(out, "expired") {
			t.Errorf("origin %q: %q", origin, out)
		}
	}
	// From the panel the script goes on to redeem the token, which fails here for want of the
	// sign-on socket.
	for _, origin := range []string{"https://panel.example.com:8443", "https://panel.example.com"} {
		if out := run(origin); !strings.Contains(out, "This sign-in link has expired or was already used") {
			t.Errorf("origin %q: %q", origin, out)
		}
	}
}
