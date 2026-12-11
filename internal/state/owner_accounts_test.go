package state

import (
	"context"
	"errors"
	"testing"
)

func TestOwnerAccounts(t *testing.T) {
	ctx := context.Background()
	s, _ := openTemp(t)
	o, err := s.CreateOwner(ctx, "acme", multiSiteLimits())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.GetOwnerAccount(ctx, o.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("account before create: %v", err)
	}
	if err := s.CreateOwnerAccount(ctx, o.ID); err != nil {
		t.Fatal(err)
	}
	if err := s.CreateOwnerAccount(ctx, o.ID); !errors.Is(err, ErrConflict) {
		t.Errorf("second account: %v", err)
	}
	if err := s.CreateOwnerAccount(ctx, 999); err == nil {
		t.Error("account for a missing owner")
	}
	if err := s.AddOwnerAccountKey(ctx, o.ID, "ssh-ed25519 AAAA one", "SHA256:one"); err != nil {
		t.Fatal(err)
	}
	if err := s.AddOwnerAccountKey(ctx, o.ID, "ssh-ed25519 AAAA one", "SHA256:one"); !errors.Is(err, ErrConflict) {
		t.Errorf("duplicate key: %v", err)
	}
	if keys, err := s.ListOwnerAccountKeys(ctx, o.ID); err != nil || len(keys) != 1 || keys[0].Fingerprint != "SHA256:one" {
		t.Errorf("keys = %+v, %v", keys, err)
	}
	if err := s.RemoveOwnerAccountKey(ctx, o.ID, "SHA256:two"); !errors.Is(err, ErrNotFound) {
		t.Errorf("removing a missing key: %v", err)
	}
	if err := s.AddOwnerAccountKey(ctx, o.ID, "ssh-ed25519 AAAA two", "SHA256:two"); err != nil {
		t.Fatal(err)
	}
	if err := s.RemoveOwnerAccountKey(ctx, o.ID, "SHA256:two"); err != nil {
		t.Fatal(err)
	}
	if all, err := s.ListOwnerAccounts(ctx, 0); err != nil || len(all) != 1 || all[0].OwnerID != o.ID {
		t.Errorf("accounts = %+v, %v", all, err)
	}
	if err := s.DeleteOwner(ctx, o.ID); err == nil {
		t.Error("deleted an owner that still has an account")
	}
	if err := s.DeleteOwnerAccount(ctx, o.ID); err != nil {
		t.Fatal(err)
	}
	if keys, _ := s.ListOwnerAccountKeys(ctx, o.ID); len(keys) != 0 {
		t.Errorf("keys outlived the account: %+v", keys)
	}
	if err := s.DeleteOwnerAccount(ctx, o.ID); !errors.Is(err, ErrNotFound) {
		t.Errorf("second delete: %v", err)
	}
}
