package state

import (
	"context"
	"testing"
	"time"
)

func TestCertFailures(t *testing.T) {
	ctx := context.Background()
	s, _ := openTemp(t)
	if got, err := s.CertFailures(ctx); err != nil || len(got) != 0 {
		t.Fatalf("empty = %v, %v", got, err)
	}
	until := time.Date(2027, 2, 1, 10, 0, 0, 0, time.UTC)
	for _, f := range []CertFailure{{Name: "a.example", Error: "first"}, {Name: "a.example", Error: "second", NotAfter: until}, {Name: "b.example", Error: "other"}} {
		if err := s.SetCertFailure(ctx, f); err != nil {
			t.Fatal(err)
		}
	}
	got, err := s.CertFailures(ctx)
	if err != nil || len(got) != 2 || got["a.example"] != (CertFailure{Name: "a.example", Error: "second", NotAfter: until}) || got["b.example"].Error != "other" || !got["b.example"].NotAfter.IsZero() {
		t.Fatalf("after set = %+v, %v", got, err)
	}
	if err := s.DeleteCertFailure(ctx, "a.example"); err != nil {
		t.Fatal(err)
	}
	if got, err := s.CertFailures(ctx); err != nil || len(got) != 1 || got["b.example"].Error != "other" {
		t.Errorf("after delete = %+v, %v", got, err)
	}
}
