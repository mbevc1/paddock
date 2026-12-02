package web

import (
	"regexp"
	"testing"
)

// TestFormPagesOfferBack keeps a way out, beside the submit button, on every page that holds
// nothing but one form. The sign-in pages are left out: there is nowhere to go back to.
func TestFormPagesOfferBack(t *testing.T) {
	back := regexp.MustCompile(`<div class="buttons"><button type="submit">[^<]+</button> <a class="button secondary" href="[^"]+">Back</a></div>`)
	for _, page := range []string{"admin_unlock.html", "cron_edit.html", "pma_go.html", "reauth.html", "reauth_continue.html", "vhost_new.html"} {
		body, err := templateFiles.ReadFile("templates/" + page)
		if err != nil {
			t.Fatal(err)
		}
		if !back.Match(body) {
			t.Errorf("%s has no Back button beside its submit button", page)
		}
	}
}
