package render

import (
	"strings"
	"testing"
)

func TestNFTables(t *testing.T) {
	f := NFTables(nil, nil)
	if f.Path != NFTablesPath || f.Mode != 0o644 {
		t.Errorf("file = %s %v", f.Path, f.Mode)
	}
	got := string(f.Data)
	for _, want := range []string{
		"table inet paddock\ndelete table inet paddock\n",
		`ip daddr 127.64.0.0/16 tcp dport 81 meta skuid != "apache" reject`,
		`ip daddr 127.0.0.1 tcp dport 81 meta skuid != "root" reject`,
		`meta skuid { 1000000001-1000065535, 1000100001-1000199999 } tcp dport 25 jump mail_refused`,
		"chain mail_refused {\n        limit rate 6/minute burst 10 packets log prefix \"paddock-smtp-blocked: \" flags skuid\n        counter reject with tcp reset\n",
		"set mail_out {\n",
		`meta skuid 1000000001-1000065535 tcp dport { 465, 587 } ct state established ct mark and 0x40000000 == 0 ct mark set ct mark or 0x40000000 add @mail_out { meta skuid . tcp dport }`,
	} {
		if !strings.Contains(got, want) {
			t.Errorf("rules lack %q:\n%s", want, got)
		}
	}
	const refused = "tcp dport { 465, 587 } jump mail_refused"
	if strings.Contains(got, refused) {
		t.Error("465 and 587 are refused with no site blocked")
	}
	got = string(NFTables([]int{6, 22}, nil).Data)
	if !strings.Contains(got, "        meta skuid { 1000000006, 1000000022 } "+refused+"\n") {
		t.Errorf("rules lack the blocked sites:\n%s", got)
	}
}
