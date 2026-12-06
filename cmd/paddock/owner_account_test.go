package main

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/mbevc1/paddock/internal/agent/ops"
)

func TestReadKeyFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "keys")
	if err := os.WriteFile(path, []byte("# laptop\nssh-ed25519 AAAA one\n\n  ssh-ed25519 AAAA two  \n"), 0o600); err != nil {
		t.Fatal(err)
	}
	keys, err := readKeyFile(path)
	if err != nil || !slices.Equal(keys, []string{"ssh-ed25519 AAAA one", "ssh-ed25519 AAAA two"}) {
		t.Errorf("readKeyFile = %q, %v", keys, err)
	}
	empty := filepath.Join(dir, "empty")
	if err := os.WriteFile(empty, []byte("# nothing\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := readKeyFile(empty); err == nil {
		t.Error("a file without keys was accepted")
	}
	big := filepath.Join(dir, "big")
	if err := os.WriteFile(big, bytes.Repeat([]byte("ssh-ed25519 AAAA x\n"), maxKeyFile/10), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := readKeyFile(big); err == nil {
		t.Error("an oversized file was accepted")
	}
}

func TestOwnerAccountUsage(t *testing.T) {
	for _, args := range [][]string{nil, {"create"}, {"list", "acme"}, {"remove", "acme", "--key", "f"}, {"create", "a", "b"}} {
		if err := runOwnerAccount(context.Background(), args, &bytes.Buffer{}, &bytes.Buffer{}); !errors.Is(err, errOwnerAccountUsage) {
			t.Errorf("%q: %v", args, err)
		}
	}
	got := describeOwnerAccount(ops.OwnerAccountView{Owner: "acme", Account: "o00003", UID: 1000100003, Keys: 1})
	if !strings.HasPrefix(got, "Created SFTP account o00003 (UID 1000100003) for owner acme with 1 key.") {
		t.Errorf("describe = %q", got)
	}
}
