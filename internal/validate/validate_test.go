package validate

import (
	"errors"
	"slices"
	"strings"
	"testing"
	"time"
)

// hostile inputs shared by the name validators.
var hostile = []string{
	"", "../v00001", "v00001/..", "v0000\x001", "v00001\n", "v00001\r\nx", "V00001",
	"v00001; rm -rf /", "$(id)", "`id`", "v00001|x", "v00001&", "v 00001", "v00001 ",
	strings.Repeat("a", 300),
}

func assertInvalid(t *testing.T, err error) {
	t.Helper()
	if !errors.Is(err, ErrInvalid) {
		t.Errorf("err = %v, want ErrInvalid", err)
	}
}

func TestVhostID(t *testing.T) {
	for id, want := range map[string]int{"v00001": 1, "v00012": 12, "v65535": 65535} {
		n, err := VhostID(id)
		if err != nil || n != want {
			t.Errorf("VhostID(%q) = %d, %v; want %d", id, n, err, want)
		}
	}
	for _, id := range append([]string{"v00000", "v65536", "v99999", "v0001", "v000001", "x00001"}, hostile...) {
		_, err := VhostID(id)
		assertInvalid(t, err)
	}
}

func TestVhostNumber(t *testing.T) {
	if id, err := VhostNumber(12); err != nil || id != "v00012" {
		t.Errorf("VhostNumber(12) = %q, %v", id, err)
	}
	for _, n := range []int{-1, 0, 65536} {
		_, err := VhostNumber(n)
		assertInvalid(t, err)
	}
}

func TestOwnerAccount(t *testing.T) {
	name, uid, err := OwnerAccount(3)
	if err != nil || name != "o00003" || uid != 1000100003 {
		t.Errorf("OwnerAccount(3) = %q, %d, %v", name, uid, err)
	}
	if name, uid, err := OwnerAccount(MaxOwnerAccountID); err != nil || name != "o99999" || uid != 1000199999 {
		t.Errorf("OwnerAccount(max) = %q, %d, %v", name, uid, err)
	}
	for _, id := range []int64{0, -1, MaxOwnerAccountID + 1} {
		if _, _, err := OwnerAccount(id); !errors.Is(err, ErrInvalid) {
			t.Errorf("OwnerAccount(%d) = %v", id, err)
		}
	}
}

func TestOwnerLibrary(t *testing.T) {
	if dir, project, err := OwnerLibrary(3); err != nil || dir != "lib/o00003" || project != 100003 {
		t.Errorf("OwnerLibrary(3) = %q, %d, %v", dir, project, err)
	}
	if _, project, err := OwnerLibrary(MaxOwnerAccountID); err != nil || project != 199999 {
		t.Errorf("OwnerLibrary(max) = %d, %v", project, err)
	}
	assertInvalid(t, func() error { _, _, err := OwnerLibrary(0); return err }())
}

func TestOwnerID(t *testing.T) {
	if err := OwnerID(3); err != nil {
		t.Error(err)
	}
	assertInvalid(t, OwnerID(0))
	assertInvalid(t, OwnerID(-3))
}

func TestDatabaseName(t *testing.T) {
	if name, err := DatabaseName("v00012", "app"); err != nil || name != "v00012_app" {
		t.Errorf("DatabaseName = %q, %v", name, err)
	}
	if name, err := DatabaseName("v00012", strings.Repeat("a", 20)); err != nil || len(name) != 27 {
		t.Errorf("20-character suffix: %q, %v", name, err)
	}
	for _, suffix := range append([]string{strings.Repeat("a", 21), "APP", "w_p", "w%p", "w-p"}, hostile...) {
		_, err := DatabaseName("v00012", suffix)
		assertInvalid(t, err)
	}
	_, err := DatabaseName("v0012", "app")
	assertInvalid(t, err)
}

func TestDBUserName(t *testing.T) {
	if name, err := DBUserName("v00012", "ro"); err != nil || name != "v00012_ro" {
		t.Errorf("DBUserName = %q, %v", name, err)
	}
	for _, suffix := range append([]string{"abcdefghi", "RO", "r_o"}, hostile...) {
		_, err := DBUserName("v00012", suffix)
		assertInvalid(t, err)
	}
}

func TestPHPVersion(t *testing.T) {
	for _, v := range []string{"8.2", "8.3", "8.4", "8.5"} {
		if err := PHPVersion(v); err != nil {
			t.Errorf("PHPVersion(%q): %v", v, err)
		}
	}
	for _, v := range append([]string{"7.4", "8", "8.3.0", "8.6", "83", " 8.3"}, hostile...) {
		assertInvalid(t, PHPVersion(v))
	}
}

func TestDomain(t *testing.T) {
	valid := map[string]string{
		"shop.example.com":               "shop.example.com",
		"Shop.Example.COM":               "shop.example.com",
		"a-b.example.co.uk":              "a-b.example.co.uk",
		"xn--bcher-kva.example":          "xn--bcher-kva.example",
		"bücher.example":                 "xn--bcher-kva.example",
		"Bücher.Example":                 "xn--bcher-kva.example",
		"ｅｘａｍｐｌｅ.com":                    "example.com",
		"münchen.de":                     "xn--mnchen-3ya.de",
		"123.example.com":                "123.example.com",
		strings.Repeat("a", 63) + ".com": strings.Repeat("a", 63) + ".com",
	}
	for in, want := range valid {
		got, err := Domain(in)
		if err != nil || got != want {
			t.Errorf("Domain(%q) = %q, %v; want %q", in, got, err, want)
		}
	}
	invalidDomains := []string{
		"", "localhost", "*.example.com", "example.com.", ".example.com", "a..example.com",
		"-a.example.com", "a-.example.com", "ab--c.example.com", "under_score.example.com",
		"192.168.1.1", "a.example。", "xn--zz.example", "ab\u05d0.example", "a\u0000b.example",
		strings.Repeat("ü", 600) + ".example", "example.com/../etc", "example.com\n", "exa\x00mple.com",
		"example.com;id", "$(id).example.com", "exa mple.com",
		strings.Repeat("a", 64) + ".com",
		strings.Repeat(strings.Repeat("a", 60)+".", 5) + "com",
	}
	for _, in := range invalidDomains {
		_, err := Domain(in)
		assertInvalid(t, err)
	}
}

func TestEmail(t *testing.T) {
	if got, err := Email("Ops+acme@Example.COM"); err != nil || got != "Ops+acme@example.com" {
		t.Errorf("Email = %q, %v", got, err)
	}
	for _, in := range []string{"", "a", "@example.com", "a@", "a@b@example.com", "a b@example.com",
		"a\n@example.com", "a\"@example.com", "a@localhost", strings.Repeat("a", 65) + "@example.com", "ä@example.com"} {
		_, err := Email(in)
		assertInvalid(t, err)
	}
}

func TestUsername(t *testing.T) {
	for _, ok := range []string{"admin", "ops.team", "a_b-c", "abc"} {
		if err := Username(ok); err != nil {
			t.Errorf("Username(%q): %v", ok, err)
		}
	}
	for _, bad := range append([]string{"ab", "1admin", "Admin", "ad min", strings.Repeat("a", 33), "admin\n"}, hostile...) {
		assertInvalid(t, Username(bad))
	}
}

func TestDumpFile(t *testing.T) {
	for _, ok := range []string{"shop.sql", "v00001_shop-20261128-101500.sql.gz", "A.sql", "shop.sql.bz2", "shop.zip", "shop.sql.zip"} {
		if err := DumpFile(ok); err != nil {
			t.Errorf("DumpFile(%q): %v", ok, err)
		}
	}
	for _, bad := range append([]string{".sql", ".hidden.sql", "dump.bz2", "dump.tar.gz", "dump.txt", "a/b.sql", "../b.sql", "a b.sql",
		strings.Repeat("a", 101) + ".sql", "dump.sql\n"}, hostile...) {
		assertInvalid(t, DumpFile(bad))
	}
}

func TestDisplayName(t *testing.T) {
	for _, ok := range []string{"Acme Ltd", "Müller & Söhne", "a"} {
		if err := DisplayName(ok); err != nil {
			t.Errorf("DisplayName(%q): %v", ok, err)
		}
	}
	for _, bad := range []string{"", " Acme", "Acme ", "Ac\nme", "Ac\x00me", "\xff", strings.Repeat("a", 65)} {
		assertInvalid(t, DisplayName(bad))
	}
}

func TestAccessPassword(t *testing.T) {
	if err := AccessPassword("correct horse battery"); err != nil {
		t.Error(err)
	}
	for _, bad := range []string{"short", strings.Repeat("a", 129), "has:colon-long", "new\nline-longer", "tab\there-long", "ümlaut-password"} {
		err := AccessPassword(bad)
		assertInvalid(t, err)
		if err != nil && strings.Contains(err.Error(), bad) {
			t.Errorf("error quotes the password: %v", err)
		}
	}
}

func TestPHPLimits(t *testing.T) {
	for _, c := range [][4]int{{128, 2, 30, 2048}, {32, 1, 1, 32}, {2048, 512, 300, 2048}} {
		if err := PHPLimits(c[0], c[1], c[2], c[3]); err != nil {
			t.Errorf("PHPLimits%v: %v", c, err)
		}
	}
	for _, c := range [][4]int{{31, 2, 30, 2048}, {4096, 2, 30, 2048}, {128, 0, 30, 2048}, {128, 513, 30, 2048},
		{128, 2, 0, 2048}, {128, 2, 301, 2048}, {-1, 2, 30, 2048}} {
		assertInvalid(t, PHPLimits(c[0], c[1], c[2], c[3]))
	}
}

func TestRetiredPHPVersions(t *testing.T) {
	before := PHPClock
	t.Cleanup(func() { PHPClock = before })
	at := func(day string) {
		d, err := time.Parse(time.DateOnly, day)
		if err != nil {
			t.Fatal(err)
		}
		PHPClock = func() time.Time { return d.Add(23*time.Hour + 59*time.Minute) }
	}
	at("2026-12-31")
	if PHPRetired("8.2") || !slices.Equal(CurrentPHPVersions(), PHPVersions) {
		t.Error("8.2 is retired on its last day of security fixes")
	}
	at("2027-01-01")
	if !PHPRetired("8.2") || PHPRetired("8.3") || PHPVersion("8.2") != nil {
		t.Error("8.2 must be retired, and still supported, the day after its security end")
	}
	if got := CurrentPHPVersions(); slices.Contains(got, "8.2") || len(got) != len(PHPVersions)-1 {
		t.Errorf("CurrentPHPVersions = %q", got)
	}
	if PHPRetired("7.4") || PHPSecurityEnd("7.4") != "" {
		t.Error("an unlisted version has a security end")
	}
}

func TestPHPReleasesEndOnTheLastDayOfAYear(t *testing.T) {
	for i, r := range PHPReleases {
		end, err := time.Parse(time.DateOnly, r.SecurityEnd)
		if err != nil || end.Month() != time.December || end.Day() != 31 {
			t.Errorf("%s: security end %q is not 31 December", r.Version, r.SecurityEnd)
		}
		if i > 0 && r.SecurityEnd <= PHPReleases[i-1].SecurityEnd {
			t.Errorf("%s ends no later than %s", r.Version, PHPReleases[i-1].Version)
		}
	}
}
