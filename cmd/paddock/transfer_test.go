package main

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/mbevc1/paddock/internal/agent/ops"
	"github.com/mbevc1/paddock/internal/transfer"
)

func TestTransferCommand(t *testing.T) {
	dir := t.TempDir()
	for _, d := range []string{"public", "transfer"} {
		if err := os.Mkdir(filepath.Join(dir, d), 0o750); err != nil {
			t.Fatal(err)
		}
	}
	var zipped bytes.Buffer
	zw := zip.NewWriter(&zipped)
	w, _ := zw.Create("index.php")
	_, _ = w.Write([]byte("<?php echo 1;"))
	_ = zw.Close()
	if err := os.WriteFile(filepath.Join(dir, "transfer/site.zip"), zipped.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	var stdout, stderr bytes.Buffer
	err := runTransfer(context.Background(), []string{"extract", "-dir", dir, "-archive", "transfer/site.zip", "-target", "public"}, &stdout, &stderr)
	if os.Geteuid() == 0 {
		if err == nil || !strings.Contains(err.Error(), "refusing to run as root") {
			t.Errorf("as root: %v", err)
		}
		return
	}
	if err != nil {
		t.Fatalf("extract: %v (%s)", err, stderr.String())
	}
	var res transfer.Result
	if err := json.Unmarshal(stdout.Bytes(), &res); err != nil || res.Files != 1 {
		t.Errorf("extract printed %q, %v", stdout.String(), err)
	}
	stdout.Reset()
	if err := runTransfer(context.Background(), []string{"export", "-dir", dir, "-out", "transfer/out.tar.gz", "-include", "public"}, &stdout, &stderr); err != nil {
		t.Fatalf("export: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, "transfer/out.tar.gz")); err != nil {
		t.Error(err)
	}
	if err := runTransfer(context.Background(), []string{"extract", "-dir", dir, "-archive", "transfer/site.zip", "-target", "logs"}, &stdout, &stderr); err == nil {
		t.Error("extracted into logs")
	}

	stdout.Reset()
	if err := runTransfer(context.Background(), []string{"tar", "-dir", dir, "-include", "public"}, &stdout, &stderr); err != nil {
		t.Fatalf("tar: %v", err)
	}
	tr := tar.NewReader(&stdout)
	var names []string
	for {
		h, err := tr.Next()
		if err != nil {
			break
		}
		names = append(names, h.Name)
	}
	if !slices.Contains(names, "public/index.php") {
		t.Errorf("tar streamed %q", names)
	}
	if err := runTransfer(context.Background(), []string{"tar", "-dir", dir, "-include", "logs"}, &stdout, &stderr); err == nil {
		t.Error("streamed logs")
	}

	zipped.Reset()
	zw = zip.NewWriter(&zipped)
	w, _ = zw.Create("wordpress/wp.php")
	_, _ = w.Write([]byte("wp"))
	_ = zw.Close()
	if err := os.WriteFile(filepath.Join(dir, "transfer/wp.zip"), zipped.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	stdout.Reset()
	if err := runTransfer(context.Background(), []string{"extract", "-dir", dir, "-archive", "transfer/wp.zip", "-target", "public", "-unwrap"}, &stdout, &stderr); err != nil {
		t.Fatalf("extract -unwrap: %v", err)
	}
	if err := json.Unmarshal(stdout.Bytes(), &res); err != nil || res.Unwrapped != "wordpress" {
		t.Errorf("extract -unwrap printed %q, %v", stdout.String(), err)
	}
	if _, err := os.Stat(filepath.Join(dir, "public/wp.php")); err != nil {
		t.Error(err)
	}
}

// tarOf builds a tar holding files, by name, below one folder.
func tarOf(t *testing.T, files map[string]string) []byte {
	t.Helper()
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	if err := tw.WriteHeader(&tar.Header{Name: "public/", Typeflag: tar.TypeDir, Mode: 0o755}); err != nil {
		t.Fatal(err)
	}
	for name, body := range files {
		if err := tw.WriteHeader(&tar.Header{Name: "public/" + name, Mode: 0o644, Size: int64(len(body))}); err != nil {
			t.Fatal(err)
		}
		_, _ = tw.Write([]byte(body))
	}
	_ = tw.Close()
	return buf.Bytes()
}

func TestSpoolRestoresAFolder(t *testing.T) {
	dir := t.TempDir()
	for _, d := range []string{"public", "transfer"} {
		if err := os.Mkdir(filepath.Join(dir, d), 0o750); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(dir, "public/stale.php"), []byte("old"), 0o600); err != nil {
		t.Fatal(err)
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	name, err := spool(root, ops.TransferDir, bytes.NewReader(tarOf(t, map[string]string{"index.php": "<?php echo 1;"})), transfer.DefaultLimits)
	if err != nil || !strings.HasPrefix(name, "transfer/.restore-") {
		t.Fatalf("spool = %q, %v", name, err)
	}
	if _, err := transfer.Extract(root, name, "public", transfer.Options{Replace: true, Unwrap: true}, transfer.DefaultLimits); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dir, "public/stale.php")); !os.IsNotExist(err) {
		t.Error("a file the backup lacks survived the restore")
	}
	if data, err := os.ReadFile(filepath.Join(dir, "public/index.php")); err != nil || string(data) != "<?php echo 1;" {
		t.Errorf("restored index.php = %q, %v", data, err)
	}

	small := transfer.Limits{MaxEntries: 1, MaxBytes: 10}
	if _, err := spool(root, ops.TransferDir, bytes.NewReader(make([]byte, 4096)), small); err == nil {
		t.Error("spooled more than the limit")
	}
	if left, _ := os.ReadDir(filepath.Join(dir, "transfer")); len(left) != 1 {
		t.Errorf("transfer holds %d files, want only the first spool", len(left))
	}
}

func TestSave(t *testing.T) {
	dir := t.TempDir()
	if err := os.Mkdir(filepath.Join(dir, "transfer"), 0o750); err != nil {
		t.Fatal(err)
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	stream := tarOf(t, map[string]string{"index.php": "x"})
	res, err := save(root, ops.TransferDir, bytes.NewReader(stream), "transfer/backup-20261204-030000.tar.gz", 1<<20)
	if err != nil || res.Bytes != int64(len(stream)) {
		t.Fatalf("save = %+v, %v", res, err)
	}
	if _, err := save(root, ops.TransferDir, bytes.NewReader(stream), "transfer/backup-20261204-030000.tar.gz", 1<<20); err == nil {
		t.Error("save overwrote an archive")
	}
	for _, out := range []string{"public/x.tar.gz", "transfer/x.zip", "transfer/.hidden.tar.gz", "transfer/../x.tar.gz"} {
		if _, err := save(root, ops.TransferDir, bytes.NewReader(stream), out, 1<<20); err == nil {
			t.Errorf("saved to %s", out)
		}
	}
	if _, err := save(root, ops.TransferDir, bytes.NewReader(stream), "transfer/big.tar.gz", 100); err == nil {
		t.Error("saved more than the limit")
	}
	if _, err := os.Stat(filepath.Join(dir, "transfer/big.tar.gz")); !os.IsNotExist(err) {
		t.Error("a refused archive stayed")
	}
}
