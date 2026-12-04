package render

import "testing"

func TestDBTuning(t *testing.T) {
	f, err := DBTuning(map[string]string{"slow_query_log": "ON", "max_connections": "300", "long_query_time": "0.5"})
	if err != nil {
		t.Fatal(err)
	}
	want := "# Written by Paddock from the Database page's settings; edits here are overwritten.\n[mysqld]\n" +
		"long_query_time=0.5\nmax_connections=300\nslow_query_log=ON\n"
	if f.Path != DBTuningPath || string(f.Data) != want || f.Mode != 0o644 {
		t.Errorf("file = %s %o\n%s", f.Path, f.Mode, f.Data)
	}
	for _, bad := range []map[string]string{{"max_connections": "300\nbind_address=0.0.0.0"}, {"bind-address": "1"}, {"x": "'1'"}} {
		if _, err := DBTuning(bad); err == nil {
			t.Errorf("rendered %v", bad)
		}
	}
}
