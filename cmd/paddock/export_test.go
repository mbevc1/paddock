package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/mbevc1/paddock/internal/agent/ops"
)

func TestMoveExport(t *testing.T) {
	dir := t.TempDir()
	src := filepath.Join(dir, "v00001-20261205-030000.tar.gz")
	if err := os.WriteFile(src, []byte("archive"), 0o600); err != nil {
		t.Fatal(err)
	}
	taken := filepath.Join(dir, "taken.tar.gz")
	if err := os.WriteFile(taken, []byte("keep"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := moveExport(src, taken); err == nil {
		t.Error("an existing file was replaced")
	}
	if b, _ := os.ReadFile(taken); string(b) != "keep" {
		t.Errorf("the existing file now holds %q", b)
	}
	dst := filepath.Join(dir, "out", "shop.tar.gz")
	if err := os.Mkdir(filepath.Dir(dst), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := moveExport(src, dst); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(dst); string(b) != "archive" {
		t.Errorf("moved export holds %q", b)
	}
	if fi, _ := os.Stat(dst); fi == nil || fi.Mode().Perm() != 0o600 {
		t.Errorf("moved export mode = %v, want 0600", fi)
	}
	if _, err := os.Stat(src); !os.IsNotExist(err) {
		t.Errorf("the original is still there: %v", err)
	}
}

func TestDescribeExport(t *testing.T) {
	got := describeExport(ops.ExportView{VhostID: "v00001", Backup: "v00001/20261205-030000",
		File: "/var/backups/paddock/exports/v00001-20261205-030000.tar.gz", Files: 120, Databases: []string{"v00001_shop"}, Bytes: 5 << 19})
	want := "Exported v00001 from backup v00001/20261205-030000 to /var/backups/paddock/exports/v00001-20261205-030000.tar.gz: " +
		"120 files, databases v00001_shop, 2.5 MB."
	if !strings.HasPrefix(got, want) || !strings.Contains(got, "password hashes") {
		t.Errorf("describeExport =\n%s\nwant it to start\n%s", got, want)
	}
}
