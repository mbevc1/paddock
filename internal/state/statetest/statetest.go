// Package statetest gives tests a fresh state.db without running every migration for each one:
// under the race detector a full migration takes about half a second. Only tests import it.
package statetest

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"testing"

	"github.com/mbevc1/paddock/internal/state"
)

var (
	once     sync.Once
	template []byte
	failed   error
)

// migrated returns the bytes of a state.db with every migration applied, made once per test binary.
func migrated() ([]byte, error) {
	once.Do(func() {
		dir, err := os.MkdirTemp("", "paddock-statetest-")
		if err != nil {
			failed = err
			return
		}
		defer os.RemoveAll(dir)
		path := filepath.Join(dir, "state.db")
		s, err := state.Open(context.Background(), path)
		if err != nil {
			failed = err
			return
		}
		if err := s.Close(); err != nil {
			failed = err
			return
		}
		// Closing the last connection folds the write-ahead log into the database file.
		if fi, err := os.Stat(path + "-wal"); err == nil && fi.Size() > 0 {
			failed = fmt.Errorf("state.db left a %d-byte write-ahead log after closing", fi.Size())
			return
		}
		template, failed = os.ReadFile(path) // #nosec G304 -- the path is this function's own temporary file.
	})
	return template, failed
}

// Path writes a fully migrated state.db into a new temporary directory of t and returns its path.
func Path(t testing.TB) string {
	t.Helper()
	b, err := migrated()
	if err != nil {
		t.Fatalf("migrated state.db: %v", err)
	}
	path := filepath.Join(t.TempDir(), "state.db")
	if err := os.WriteFile(path, b, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// Open opens a fully migrated state.db of its own for t and closes it when t ends.
func Open(t testing.TB) *state.Store {
	t.Helper()
	s, err := state.Open(context.Background(), Path(t))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s
}
