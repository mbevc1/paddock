package render

import (
	"strings"
	"testing"
)

func TestNFTables(t *testing.T) {
	f := NFTables()
	if f.Path != NFTablesPath || f.Mode != 0o644 {
		t.Errorf("file = %s %v", f.Path, f.Mode)
	}
	got := string(f.Data)
	for _, want := range []string{
		"table inet paddock\ndelete table inet paddock\n",
		`ip daddr 127.64.0.0/16 tcp dport 81 meta skuid != "apache" reject`,
		`ip daddr 127.0.0.1 tcp dport 81 meta skuid != "root" reject`,
		`meta skuid { 1000000001-1000065535, 1000100001-1000199999 } tcp dport 25 limit rate 6/minute burst 10 packets log prefix "paddock-smtp-blocked: " flags skuid`,
		`meta skuid { 1000000001-1000065535, 1000100001-1000199999 } tcp dport 25 counter reject with tcp reset`,
		"set mail_out {\n",
		`meta skuid 1000000001-1000065535 tcp dport { 465, 587 } ct state established ct mark and 0x40000000 == 0 ct mark set ct mark or 0x40000000 add @mail_out { meta skuid . tcp dport }`,
	} {
		if !strings.Contains(got, want) {
			t.Errorf("rules lack %q:\n%s", want, got)
		}
	}
	if log, block := strings.Index(got, "log prefix"), strings.Index(got, "reject with tcp reset"); log < 0 || block < log {
		t.Error("the block comes before the log line, so nothing is logged")
	}
}
