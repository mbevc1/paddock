package store

import (
	"context"
	"errors"
	"testing"
	"time"
)

func TestInvitations(t *testing.T) {
	ctx := context.Background()
	s := openTemp(t)
	now := time.Date(2026, 12, 19, 12, 0, 0, 0, time.UTC)
	s.SetClock(func() time.Time { return now })
	bob, err := s.CreateUser(ctx, "bob", RoleOwner, 3, "unusable")
	if err != nil {
		t.Fatal(err)
	}
	if err := s.SetMustChangePassword(ctx, bob.ID, true); err != nil {
		t.Fatal(err)
	}
	expires := now.Add(72 * time.Hour)
	if err := s.SetInvitation(ctx, bob.ID, "hash-1", expires); err != nil {
		t.Fatal(err)
	}
	if got, err := s.InvitedUser(ctx, "hash-1"); err != nil || got.ID != bob.ID {
		t.Errorf("invited user = %+v, %v", got, err)
	}
	if _, err := s.InvitedUser(ctx, "other"); !errors.Is(err, ErrNotFound) {
		t.Errorf("an unknown token = %v, want not found", err)
	}
	if pending, err := s.Invitations(ctx, 3); err != nil || len(pending) != 1 || !pending[bob.ID].Equal(expires) {
		t.Errorf("owner 3's invitations = %v, %v", pending, err)
	}

	// A new link replaces the old one.
	if err := s.SetInvitation(ctx, bob.ID, "hash-2", expires.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	if _, err := s.InvitedUser(ctx, "hash-1"); !errors.Is(err, ErrNotFound) {
		t.Errorf("the replaced token = %v, want not found", err)
	}

	now = expires.Add(2 * time.Hour)
	if _, err := s.InvitedUser(ctx, "hash-2"); !errors.Is(err, ErrNotFound) {
		t.Errorf("an expired token = %v, want not found", err)
	}
	if _, err := s.AcceptInvitation(ctx, "hash-2", "new-hash"); !errors.Is(err, ErrNotFound) {
		t.Errorf("accepting an expired token = %v, want not found", err)
	}
	if pending, _ := s.Invitations(ctx, 3); len(pending) != 1 {
		t.Errorf("an expired invitation is no longer listed: %v", pending)
	}

	now = expires
	got, err := s.AcceptInvitation(ctx, "hash-2", "new-hash")
	if err != nil || got.ID != bob.ID {
		t.Fatalf("accept = %+v, %v", got, err)
	}
	if u, _ := s.GetUser(ctx, bob.ID); u.PasswordHash != "new-hash" || u.MustChangePassword {
		t.Errorf("bob after accepting = %+v", u)
	}
	if _, err := s.AcceptInvitation(ctx, "hash-2", "again"); !errors.Is(err, ErrNotFound) {
		t.Errorf("a used token = %v, want not found", err)
	}
	if pending, _ := s.Invitations(ctx, 3); len(pending) != 0 {
		t.Errorf("invitations after accepting = %v", pending)
	}

	carol, err := s.CreateUser(ctx, "carol", RoleOwner, 3, "unusable")
	if err != nil {
		t.Fatal(err)
	}
	if err := s.SetInvitation(ctx, carol.ID, "hash-3", now.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	if err := s.DeleteUser(ctx, carol.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := s.InvitedUser(ctx, "hash-3"); !errors.Is(err, ErrNotFound) {
		t.Errorf("a removed user's token = %v, want not found", err)
	}
	if err := s.SetInvitation(ctx, carol.ID, "hash-4", now.Add(time.Hour)); err == nil {
		t.Error("invited a removed user")
	}
}
