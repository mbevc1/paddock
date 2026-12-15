package render

import "testing"

func TestDBListen(t *testing.T) {
	f, err := DBListen([]string{"10.8.0.5", "192.168.1.20"})
	if err != nil {
		t.Fatal(err)
	}
	want := "# Written by Paddock from the Database page's listen addresses; edits here are overwritten.\n" +
		"# Read after paddock.cnf, so this bind-address replaces its 127.0.0.1.\n[mysqld]\nbind-address=127.0.0.1,10.8.0.5,192.168.1.20\n"
	if f.Path != DBListenPath || string(f.Data) != want || f.Mode != 0o644 {
		t.Errorf("file = %s %o\n%s", f.Path, f.Mode, f.Data)
	}
	for _, bad := range [][]string{nil, {"0.0.0.0"}, {"10.8.0.5\nskip-grant-tables"}, {"127.0.0.1"}, {"db.example.com"}} {
		if _, err := DBListen(bad); err == nil {
			t.Errorf("rendered %q", bad)
		}
	}
}
