package state

import (
	"context"
	"slices"
	"testing"
	"time"
)

func TestMailDirect(t *testing.T) {
	ctx := context.Background()
	s := openTemp(t)
	now := time.Date(2026, 12, 29, 23, 58, 0, 0, time.UTC)
	const site, other = 1_000_000_006, 1_000_000_007
	read := func(c ...MailCounter) {
		t.Helper()
		if err := s.AddMailDirect(ctx, c, now, now.AddDate(0, 0, -29)); err != nil {
			t.Fatal(err)
		}
	}
	want := func(step string, uid int, want ...MailDirect) {
		t.Helper()
		if got, err := s.MailDirectFor(ctx, uid, now); err != nil || !slices.Equal(got, want) {
			t.Errorf("%s: %+v, %v; want %+v", step, got, err, want)
		}
	}
	want("before any read", site)
	read(MailCounter{site, 587, 3}, MailCounter{site, 465, 1}, MailCounter{other, 587, 9})
	want("first read", site, MailDirect{465, 1, 1}, MailDirect{587, 3, 3})
	read(MailCounter{site, 587, 3}, MailCounter{site, 465, 1}, MailCounter{other, 587, 9})
	want("nothing new", site, MailDirect{465, 1, 1}, MailDirect{587, 3, 3})

	now = now.Add(5 * time.Minute)
	read(MailCounter{site, 587, 5}, MailCounter{site, 465, 1}, MailCounter{other, 587, 9})
	want("two more after midnight", site, MailDirect{465, 0, 1}, MailDirect{587, 2, 5})

	read(MailCounter{site, 587, 4})
	want("a lower counter was reset", site, MailDirect{465, 0, 1}, MailDirect{587, 6, 9})
	read()
	read(MailCounter{site, 587, 7})
	want("a counter that was gone starts from zero", site, MailDirect{465, 0, 1}, MailDirect{587, 13, 16})

	now = now.AddDate(0, 0, 29)
	read(MailCounter{site, 587, 7})
	want("the first day is dropped", site, MailDirect{587, 0, 13})
	want("the other site", other)
}
