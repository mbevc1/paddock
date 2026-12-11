package state

import (
	"context"
	"errors"
	"slices"
	"testing"
)

func TestOwnerLibraries(t *testing.T) {
	ctx := context.Background()
	s, _ := openTemp(t)
	o, err := s.CreateOwner(ctx, "acme", multiSiteLimits())
	if err != nil {
		t.Fatal(err)
	}
	if has, err := s.HasOwnerLibrary(ctx, o.ID); err != nil || has {
		t.Fatalf("library before create: %v, %v", has, err)
	}
	if err := s.CreateOwnerLibrary(ctx, o.ID); err != nil {
		t.Fatal(err)
	}
	if err := s.CreateOwnerLibrary(ctx, o.ID); !errors.Is(err, ErrConflict) {
		t.Errorf("second create: %v", err)
	}
	if err := s.CreateOwnerLibrary(ctx, 999); err == nil {
		t.Error("library for a missing owner")
	}
	if has, err := s.HasOwnerLibrary(ctx, o.ID); err != nil || !has {
		t.Errorf("library after create: %v, %v", has, err)
	}
	if all, err := s.ListOwnerLibraries(ctx, 0); err != nil || !slices.Equal(all, []int64{o.ID}) {
		t.Errorf("libraries = %v, %v", all, err)
	}
	if err := s.DeleteOwner(ctx, o.ID); err == nil {
		t.Error("deleted an owner that still has a library")
	}
	if err := s.DeleteOwnerLibrary(ctx, o.ID); err != nil {
		t.Fatal(err)
	}
	if err := s.DeleteOwnerLibrary(ctx, o.ID); !errors.Is(err, ErrNotFound) {
		t.Errorf("second delete: %v", err)
	}
}
