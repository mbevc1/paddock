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
