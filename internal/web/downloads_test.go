package web

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/mbevc1/paddock/internal/agent/ops"
)

func TestDownloadsPerUserAreCapped(t *testing.T) {
	h, b := vhostBrowser(t)
	path := filepath.Join(t.TempDir(), "shop.sql.gz")
	if err := os.WriteFile(path, []byte("0123456789"), 0o600); err != nil {
		t.Fatal(err)
	}
	opened := 0
	h.agent.onFile("db.dumps.open", func(json.RawMessage) (*os.File, any, error) {
		opened++
		f, err := os.Open(path)
		return f, ops.DumpFile{Name: "shop.sql.gz", Size: 10}, err
	})
	alice := mustUser(t, h.store, "alice")
	for range maxDownloads {
		if !h.srv.downloads.take(alice.ID, maxDownloads) {
			t.Fatal("a download below the cap was refused")
		}
	}
	if rec := b.do("POST", "/vhosts/v00006/dumps/download", url.Values{"file": {"shop.sql.gz"}}); rec.Code != http.StatusTooManyRequests || opened != 0 {
		t.Errorf("download over the cap = %d, files opened %d", rec.Code, opened)
	}
	h.srv.downloads.give(alice.ID)
	if rec := b.do("POST", "/vhosts/v00006/dumps/download", url.Values{"file": {"shop.sql.gz"}}); rec.Code != http.StatusOK || rec.Body.String() != "0123456789" {
		t.Errorf("download after one ended = %d %q", rec.Code, rec.Body.String())
	}
}

// A client that stops reading lets go of the download, and of the agent's file, once its writes
// have stalled for the stall time; one that reads gets the whole file, however long it takes.
func TestStalledDownloadsAreDropped(t *testing.T) {
	h := newHarness(t)
	h.srv.downloadStall = 200 * time.Millisecond
	body := bytes.Repeat([]byte("x"), 64<<20)
	done := make(chan struct{}, 2)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h.srv.serveDownload(w, r, ops.DumpFile{Name: "big.bin"}, bytes.NewReader(body))
		done <- struct{}{}
	}))
	defer srv.Close()

	conn, err := (&net.Dialer{}).DialContext(context.Background(), "tcp", srv.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if _, err := io.WriteString(conn, "GET / HTTP/1.1\r\nHost: x\r\n\r\n"); err != nil {
		t.Fatal(err)
	}
	if _, err := bufio.NewReader(conn).Peek(1); err != nil {
		t.Fatal(err)
	}
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("a stalled download held on")
	}

	req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, srv.URL, nil)
	if err != nil {
		t.Fatal(err)
	}
	res, err := srv.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	n, err := io.Copy(io.Discard, res.Body)
	if err != nil || n != int64(len(body)) {
		t.Errorf("a reading client got %d bytes, %v", n, err)
	}
}
