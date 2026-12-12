package web

import (
	"context"
	"encoding/json"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/mbevc1/paddock/internal/agent/ops"
	"github.com/mbevc1/paddock/internal/api"
)

// A message in a link shows only when the panel wrote it, so a crafted link cannot put its own
// words on a panel page.
func TestCraftedMessagesAreNotShown(t *testing.T) {
	h, b := sftpBrowser(t, ops.OwnerAccountDetail{Account: "o00003", Exists: true, Keys: []ops.KeyView{}, Folders: []string{}})
	for _, link := range []string{"/sftp?flash=Session+expired.+Sign+in+at+evil.example", "/sftp?error=Session+expired.+Sign+in+at+evil.example"} {
		if body := b.do("GET", link, nil).Body.String(); strings.Contains(body, "evil.example") {
			t.Errorf("%s shows the crafted message", link)
		}
	}

	h.agent.on("owner.account.password", func(*api.Actor, string, json.RawMessage) (any, error) { return nil, nil })
	rec := b.do("POST", "/sftp/password", url.Values{"password": {"another long password"}})
	wantRedirect(t, rec, "/sftp?flash=")
	if body := b.do("GET", rec.Header().Get("Location"), nil).Body.String(); !strings.Contains(body, `<p class="flash" role="status">SFTP password changed.</p>`) {
		t.Error("the panel's own message is not shown")
	}

	signed, err := url.Parse(withFlash("/sftp", "Done."))
	if err != nil {
		t.Fatal(err)
	}
	q := signed.Query()
	asError := url.Values{"error": {q.Get("flash")}, "error_sig": {q.Get("flash_sig")}}
	if got := queryMessage(httptest.NewRequestWithContext(context.Background(), "GET", "/sftp?"+asError.Encode(), nil), "error"); got != "" {
		t.Errorf("a flash's signature works as an error's: %q", got)
	}
	tampered := url.Values{"flash": {"Done!"}, "flash_sig": {q.Get("flash_sig")}}
	if got := queryMessage(httptest.NewRequestWithContext(context.Background(), "GET", "/sftp?"+tampered.Encode(), nil), "flash"); got != "" {
		t.Errorf("a changed message keeps its signature: %q", got)
	}
}
