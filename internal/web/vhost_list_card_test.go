package web

import (
	"regexp"
	"testing"
)

// The vhosts list sits in a card like every other list, so its edges and row hover match.
func TestVhostsListIsInACard(t *testing.T) {
	_, b := certsHarness(t)
	body := b.do("GET", "/vhosts", nil).Body.String()
	if !regexp.MustCompile(`<section class="flush">\s*<table>\s*<thead><tr><th>Domain</th>`).MatchString(body) {
		t.Errorf("the vhosts table is not in a card:\n%.3000s", body)
	}
}
