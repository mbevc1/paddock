package ops

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/mbevc1/paddock/internal/api"
	"github.com/mbevc1/paddock/internal/auth"
)

// A wrong admin code makes the agent wait before it checks another for that admin, doubling
// with each one, so neither the panel nor a compromised web process can guess codes quickly.
func TestAdminCodeGuessesBackOff(t *testing.T) {
	ctx := context.Background()
	e := newEnv(t)
	web := e.client(webUID)
	var enrolled TOTPEnrollment
	if err := e.client(0).Call(ctx, "admin.add", nil, "", AdminAddArgs{UserID: 1, Username: "admin"}, &enrolled); err != nil {
		t.Fatal(err)
	}
	if err := e.client(0).Call(ctx, "admin.add", nil, "", AdminAddArgs{UserID: 2, Username: "other"}, &enrolled); err != nil {
		t.Fatal(err)
	}
	otherSecret := secretFromURI(t, enrolled.TOTPURI)
	var first TOTPEnrollment
	if err := e.client(0).Call(ctx, "admin.totp.reset", nil, "", AdminUserArgs{UserID: 1}, &first); err != nil {
		t.Fatal(err)
	}
	secret := secretFromURI(t, first.TOTPURI)
	verify := func(user int64, code string) error {
		return web.Call(ctx, "admin.totp.verify", nil, "", TOTPVerifyArgs{UserID: user, Code: code}, nil)
	}
	step := auth.TOTPStep(e.now)
	waiting := func(err error) bool {
		e := api.AsError(err)
		return e != nil && e.Code == api.CodeTOTPInvalid && strings.Contains(e.Message, "try again in")
	}

	wantCode(t, verify(1, "000000"), api.CodeTOTPInvalid)
	if err := verify(1, auth.TOTPCode(secret, step)); !waiting(err) {
		t.Errorf("the right code just after a wrong one: %v", err)
	}
	if err := verify(2, auth.TOTPCode(otherSecret, step)); err != nil {
		t.Errorf("another admin is held up: %v", err)
	}

	e.now = e.now.Add(time.Second)
	wantCode(t, verify(1, "111111"), api.CodeTOTPInvalid)
	e.now = e.now.Add(time.Second)
	if err := verify(1, auth.TOTPCode(secret, step)); !waiting(err) {
		t.Errorf("one second after the second wrong code: %v", err)
	}
	e.now = e.now.Add(time.Second)
	if err := verify(1, auth.TOTPCode(secret, auth.TOTPStep(e.now))); err != nil {
		t.Errorf("the right code once the wait is over: %v", err)
	}

	// A code that was already used must not reset the count: it proves nothing about the secret.
	used := auth.TOTPCode(secret, auth.TOTPStep(e.now))
	wantCode(t, verify(1, "333333"), api.CodeTOTPInvalid)
	e.now = e.now.Add(time.Second)
	wantCode(t, verify(1, used), api.CodeTOTPInvalid)
	wantCode(t, verify(1, "444444"), api.CodeTOTPInvalid)
	e.now = e.now.Add(time.Second)
	if err := verify(1, auth.TOTPCode(secret, auth.TOTPStep(e.now)+1)); !waiting(err) {
		t.Errorf("a replayed code reset the wait: %v", err)
	}
	e.now = e.now.Add(2 * time.Second)

	// A success clears the count, and a code sent with an admin operation counts the same.
	admin := &api.Actor{UserID: 1, Role: api.RoleAdmin}
	if err := e.client(0).Call(ctx, "admin.window.close", nil, "", AdminUserArgs{UserID: 1}, nil); err != nil {
		t.Fatal(err)
	}
	wantCode(t, web.Call(ctx, "owner.list", admin, "222222", struct{}{}, nil), api.CodeTOTPInvalid)
	if err := web.Call(ctx, "owner.list", admin, auth.TOTPCode(secret, auth.TOTPStep(e.now)+1), struct{}{}, nil); !waiting(err) {
		t.Errorf("an admin operation's code just after a wrong one: %v", err)
	}

	// The wait stops growing at 15 minutes.
	e.now = e.now.Add(time.Hour)
	for range 14 {
		wantCode(t, verify(2, "555555"), api.CodeTOTPInvalid)
		e.now = e.now.Add(15*time.Minute + time.Second)
	}
	wantCode(t, verify(2, "666666"), api.CodeTOTPInvalid)
	if err := verify(2, auth.TOTPCode(otherSecret, auth.TOTPStep(e.now))); !waiting(err) || !strings.Contains(err.Error(), "try again in 15m0s") {
		t.Errorf("after 15 wrong codes: %v", err)
	}
}
