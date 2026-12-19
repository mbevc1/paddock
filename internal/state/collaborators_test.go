package state

import (
	"context"
	"errors"
	"testing"
)

// collabFixture is an owner with two sites, each with an access account, and a second owner
// with one site.
func collabFixture(t *testing.T) (*Store, Owner, []Vhost, Vhost) {
	t.Helper()
	ctx := context.Background()
	s := openTemp(t)
	if err := s.AddPHPVersion(ctx, "8.3"); err != nil {
		t.Fatal(err)
	}
	o, err := s.CreateOwner(ctx, "acme", multiSiteLimits())
	if err != nil {
		t.Fatal(err)
	}
	other, err := s.CreateOwner(ctx, "other", multiSiteLimits())
	if err != nil {
		t.Fatal(err)
	}
	var sites []Vhost
	for _, d := range []string{"a.example.com", "b.example.com"} {
		v, err := s.CreateVhost(ctx, o.ID, "8.3", d, nil)
		if err != nil {
			t.Fatal(err)
		}
		if err := s.CreateAccessAccount(ctx, v.N, v.ID); err != nil {
			t.Fatal(err)
		}
		sites = append(sites, v)
	}
	foreign, err := s.CreateVhost(ctx, other.ID, "8.3", "c.example.com", nil)
	if err != nil {
		t.Fatal(err)
	}
	return s, o, sites, foreign
}

func TestOwnerUsersSyncAndAccess(t *testing.T) {
	ctx := context.Background()
	s, o, _, _ := collabFixture(t)

	if a, err := s.OwnerUserAccess(ctx, o.ID, 7); err != nil || a.Synced {
		t.Fatalf("before any sync: %+v, %v", a, err)
	}
	if err := s.SyncOwnerUsers(ctx, o.ID, 7, []OwnerUser{{ID: 7}, {ID: 8}, {ID: 9, Disabled: true}}); err != nil {
		t.Fatal(err)
	}
	for id, want := range map[int64]UserAccess{
		7:  {Synced: true, Known: true, Primary: true},
		8:  {Synced: true, Known: true},
		9:  {Synced: true, Known: true, Disabled: true},
		10: {Synced: true},
	} {
		if got, err := s.OwnerUserAccess(ctx, o.ID, id); err != nil || got != want {
			t.Errorf("user %d = %+v, %v; want %+v", id, got, err, want)
		}
	}
	if err := s.SyncOwnerUsers(ctx, o.ID, 7, []OwnerUser{{ID: 8}}); err == nil {
		t.Error("a sync whose primary user is not among the users was accepted")
	}
	if err := s.SyncOwnerUsers(ctx, 999, 1, []OwnerUser{{ID: 1}}); !errors.Is(err, ErrNotFound) {
		t.Errorf("sync for a missing owner = %v", err)
	}
	if err := s.SyncOwnerUsers(ctx, o.ID, 8, []OwnerUser{{ID: 8}}); err != nil {
		t.Fatal(err)
	}
	if got, _ := s.OwnerUserAccess(ctx, o.ID, 7); got.Known {
		t.Error("a user dropped from the sync is still known")
	}
	if got, _ := s.OwnerUserAccess(ctx, o.ID, 8); !got.Primary {
		t.Error("the new primary user is not primary")
	}
}

func TestCollaboratorGrantsAndKeys(t *testing.T) {
	ctx := context.Background()
	s, o, sites, foreign := collabFixture(t)
	a, b := sites[0], sites[1]
	if err := s.SyncOwnerUsers(ctx, o.ID, 7, []OwnerUser{{ID: 7}, {ID: 8}}); err != nil {
		t.Fatal(err)
	}

	if _, err := s.SetGrants(ctx, o.ID, 8, []int{a.N, foreign.N}); err == nil {
		t.Error("another owner's site was granted")
	}
	if _, err := s.SetGrants(ctx, o.ID, 7, []int{a.N}); err == nil {
		t.Error("the primary user was given grants")
	}
	if _, err := s.SetGrants(ctx, o.ID, 99, []int{a.N}); !errors.Is(err, ErrNotFound) {
		t.Errorf("grants for an unknown user = %v", err)
	}
	if _, err := s.SetGrants(ctx, o.ID, 8, []int{a.N, b.N}); err != nil {
		t.Fatal(err)
	}
	if got, err := s.GrantedVhosts(ctx, 8); err != nil || len(got) != 2 {
		t.Fatalf("grants = %v, %v", got, err)
	}
	if got, err := s.OwnerGrants(ctx, o.ID); err != nil || len(got) != 1 || len(got[8]) != 2 || got[8][0] != a.ID || got[8][1] != b.ID {
		t.Errorf("owner grants = %v, %v", got, err)
	}

	for _, k := range []struct {
		account, fp string
		by          int64
	}{{a.ID, "SHA256:own-a", 8}, {b.ID, "SHA256:own-b", 8}, {a.ID, "SHA256:primary-a", 7}, {a.ID, "SHA256:admin-a", 0}} {
		if err := s.AddSSHKey(ctx, k.account, "ssh-ed25519 AAAA "+k.fp, k.fp, k.by); err != nil {
			t.Fatal(err)
		}
	}
	if by, err := s.SSHKeyAddedBy(ctx, a.ID, "SHA256:own-a"); err != nil || by != 8 {
		t.Errorf("own-a added by %d, %v", by, err)
	}
	if by, err := s.SSHKeyAddedBy(ctx, a.ID, "SHA256:admin-a"); err != nil || by != 0 {
		t.Errorf("admin-a added by %d, %v", by, err)
	}

	revoked, err := s.SetGrants(ctx, o.ID, 8, []int{a.N})
	if err != nil {
		t.Fatal(err)
	}
	if len(revoked) != 1 || revoked[0] != b.N {
		t.Errorf("revoked = %v, want [%d]", revoked, b.N)
	}
	if keys, _ := s.ListSSHKeys(ctx, b.ID); len(keys) != 0 {
		t.Errorf("the collaborator's key stayed on a site taken back: %+v", keys)
	}

	if err := s.SyncOwnerUsers(ctx, o.ID, 7, []OwnerUser{{ID: 7}, {ID: 8, Disabled: true}}); err != nil {
		t.Fatal(err)
	}
	active := func(account string) map[string]bool {
		keys, err := s.ListSSHKeys(ctx, account)
		if err != nil {
			t.Fatal(err)
		}
		m := map[string]bool{}
		for _, k := range keys {
			m[k.Fingerprint] = k.Active
		}
		return m
	}
	if got := active(a.ID); got["SHA256:own-a"] || !got["SHA256:primary-a"] || !got["SHA256:admin-a"] {
		t.Errorf("keys while the collaborator is disabled = %v", got)
	}
	if err := s.SyncOwnerUsers(ctx, o.ID, 7, []OwnerUser{{ID: 7}, {ID: 8}}); err != nil {
		t.Fatal(err)
	}
	if got := active(a.ID); !got["SHA256:own-a"] {
		t.Errorf("keys after enabling the collaborator again = %v", got)
	}

	if err := s.SyncOwnerUsers(ctx, o.ID, 7, []OwnerUser{{ID: 7}}); err != nil {
		t.Fatal(err)
	}
	if got := active(a.ID); len(got) != 2 || got["SHA256:own-a"] {
		t.Errorf("keys after removing the collaborator = %v", got)
	}
	if got, _ := s.GrantedVhosts(ctx, 8); len(got) != 0 {
		t.Errorf("a removed collaborator keeps grants %v", got)
	}
}

func TestGrantsGoWithTheSite(t *testing.T) {
	ctx := context.Background()
	s, o, sites, _ := collabFixture(t)
	if err := s.SyncOwnerUsers(ctx, o.ID, 7, []OwnerUser{{ID: 7}, {ID: 8}}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.SetGrants(ctx, o.ID, 8, []int{sites[0].N, sites[1].N}); err != nil {
		t.Fatal(err)
	}
	if err := s.DeleteAccessAccount(ctx, sites[1].ID); err != nil {
		t.Fatal(err)
	}
	if err := s.DeleteVhost(ctx, sites[1].N); err != nil {
		t.Fatal(err)
	}
	if got, err := s.GrantedVhosts(ctx, 8); err != nil || len(got) != 1 || got[0] != sites[0].N {
		t.Errorf("grants after deleting a site = %v, %v", got, err)
	}
}

func TestCollaboratorLimit(t *testing.T) {
	ctx := context.Background()
	s := openTemp(t)
	if got := DefaultLimits().MaxCollaborators; got != 3 {
		t.Errorf("default collaborator limit = %d, want 3", got)
	}
	l := DefaultLimits()
	l.MaxCollaborators = 5
	o, err := s.CreateOwner(ctx, "acme", l)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := s.GetLimits(ctx, o.ID); err != nil || got.MaxCollaborators != 5 {
		t.Errorf("stored collaborator limit = %d, %v", got.MaxCollaborators, err)
	}
	l.MaxCollaborators = -1
	if err := s.SetLimits(ctx, o.ID, l); !errors.Is(err, ErrConflict) {
		t.Errorf("a negative collaborator limit: %v, want a conflict", err)
	}

	if n, err := s.CountCollaborators(ctx, o.ID); err != nil || n != 0 {
		t.Errorf("collaborators of a new owner = %d, %v", n, err)
	}
	users := []OwnerUser{{ID: 1}, {ID: 2}, {ID: 3, Disabled: true}}
	if err := s.SyncOwnerUsers(ctx, o.ID, 1, users); err != nil {
		t.Fatal(err)
	}
	if n, err := s.CountCollaborators(ctx, o.ID); err != nil || n != 2 {
		t.Errorf("collaborators = %d, %v; want the two users besides the primary, disabled ones included", n, err)
	}
}
