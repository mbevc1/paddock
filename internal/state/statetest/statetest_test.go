package statetest

import (
	"context"
	"testing"

	"github.com/mbevc1/paddock/internal/state"
)

func TestCopiesAreMigratedAndSeparate(t *testing.T) {
	ctx := context.Background()
	a, b := Open(t), Open(t)
	if _, err := a.CreateOwner(ctx, "acme", state.DefaultLimits()); err != nil {
		t.Fatal(err)
	}
	if owners, err := b.ListOwners(ctx); err != nil || len(owners) != 0 {
		t.Errorf("a second copy sees %d owners, %v; want its own empty database", len(owners), err)
	}
	if relay, err := a.MailRelay(ctx); err != nil || relay.Port != 587 {
		t.Errorf("the newest migration's table: %+v, %v", relay, err)
	}
}
