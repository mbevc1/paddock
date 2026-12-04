package mariadb

import (
	"errors"
	"testing"
)

func TestSettingCanonical(t *testing.T) {
	const ram = 8 << 30
	for _, tc := range []struct{ name, value, want string }{
		{"innodb_buffer_pool_size", "268435456", "268435456"},
		{"innodb_buffer_pool_size", "6442450944", "6442450944"},
		{"max_connections", " 300 ", "300"},
		{"max_allowed_packet", "67108864", "67108864"},
		{"wait_timeout", "600", "600"},
		{"slow_query_log", "on", "ON"},
		{"slow_query_log", "0", "OFF"},
		{"long_query_time", "0.5", "0.5"},
		{"long_query_time", "2", "2"},
		{"long_query_time", "1.23456", "1.235"},
	} {
		s, err := LookupSetting(tc.name)
		if err != nil {
			t.Fatal(err)
		}
		if got, err := s.Canonical(tc.value, ram); err != nil || got != tc.want {
			t.Errorf("%s=%q: %q, %v; want %q", tc.name, tc.value, got, err, tc.want)
		}
	}
	for _, tc := range []struct{ name, value string }{
		{"innodb_buffer_pool_size", "100000000"},  // not a 128 MB step
		{"innodb_buffer_pool_size", "6576668672"}, // over 75 % of 8 GB
		{"innodb_buffer_pool_size", "64M"},
		{"max_connections", "10"},
		{"max_connections", "5001"},
		{"max_allowed_packet", "8388608"},
		{"wait_timeout", "1e3"},
		{"slow_query_log", "yes"},
		{"long_query_time", "NaN"},
		{"long_query_time", "0.01"},
		{"long_query_time", "1; DROP DATABASE x"},
	} {
		s, _ := LookupSetting(tc.name)
		if got, err := s.Canonical(tc.value, ram); !errors.Is(err, ErrSetting) {
			t.Errorf("%s=%q accepted as %q", tc.name, tc.value, got)
		}
	}
	if _, err := LookupSetting("bind_address"); !errors.Is(err, ErrSetting) {
		t.Error("bind_address is offered")
	}
}

func TestMaxBufferPool(t *testing.T) {
	if got := MaxBufferPool(8 << 30); got != 6<<30 {
		t.Errorf("8 GB: %v", got)
	}
	if got := MaxBufferPool(100 << 20); got != 128<<20 {
		t.Errorf("a tiny server: %v", got)
	}
}

func TestSetGlobal(t *testing.T) {
	if got, err := SetGlobal("max_connections", "300"); err != nil || got != "SET GLOBAL max_connections = 300;\n" {
		t.Errorf("set = %q, %v", got, err)
	}
	if got, err := SetGlobal("slow_query_log", ""); err != nil || got != "SET GLOBAL slow_query_log = DEFAULT;\n" {
		t.Errorf("reset = %q, %v", got, err)
	}
	for _, bad := range [][2]string{{"bind_address", "0.0.0.0"}, {"max_connections", "300; DROP DATABASE x"}, {"long_query_time", "'1'"}} {
		if _, err := SetGlobal(bad[0], bad[1]); err == nil {
			t.Errorf("SetGlobal(%q, %q) accepted", bad[0], bad[1])
		}
	}
}
