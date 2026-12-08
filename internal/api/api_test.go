package api

import (
	"encoding/json"
	"errors"
	"fmt"
	"testing"
)

// An upgrade puts the new binary on disk before it restarts the agent, so a paddock command run
// in between talks to the old agent: these names are the protocol, not Go details.
func TestWireFormat(t *testing.T) {
	for _, c := range []struct {
		name string
		v    any
		want string
	}{
		{"full request", Request{ID: "r1", Op: "vhost.get", Actor: &Actor{UserID: 7, Role: RoleOwner, OwnerID: 3, ImpersonatedBy: 1}, AdminTOTP: "123456", Args: json.RawMessage(`{"vhost_id":"v00001"}`)},
			`{"id":"r1","op":"vhost.get","actor":{"user_id":7,"role":"owner","owner_id":3,"impersonated_by":1},"admin_totp":"123456","args":{"vhost_id":"v00001"}}`},
		{"bare request", Request{ID: "r2", Op: "ping"}, `{"id":"r2","op":"ping"}`},
		{"admin actor", Actor{UserID: 1, Role: RoleAdmin}, `{"user_id":1,"role":"admin"}`},
		{"result", Response{ID: "r1", OK: true, Result: json.RawMessage(`{"job_id":"j1"}`), FD: true}, `{"id":"r1","ok":true,"result":{"job_id":"j1"},"fd":true}`},
		{"error", Response{ID: "r1", Error: &Error{Code: CodeForbidden, Message: "not yours"}}, `{"id":"r1","ok":false,"error":{"code":"forbidden","message":"not yours"}}`},
		{"job", JobResult{JobID: "j1"}, `{"job_id":"j1"}`},
	} {
		got, err := json.Marshal(c.v)
		if err != nil {
			t.Fatal(err)
		}
		if string(got) != c.want {
			t.Errorf("%s = %s, want %s", c.name, got, c.want)
		}
	}
}

func TestErrorCodes(t *testing.T) {
	for code, want := range map[Code]string{
		CodeInvalidArgument: "invalid_argument",
		CodeNotFound:        "not_found",
		CodeForbidden:       "forbidden",
		CodeLimitExceeded:   "limit_exceeded",
		CodeConflict:        "conflict",
		CodeTOTPRequired:    "totp_required",
		CodeTOTPInvalid:     "totp_invalid",
		CodeApplyFailed:     "apply_failed",
		CodeInternal:        "internal",
	} {
		if string(code) != want {
			t.Errorf("code %q, want %q", code, want)
		}
	}
}

func TestErrorfAndAsError(t *testing.T) {
	e := Errorf(CodeLimitExceeded, "%d of %d vhosts", 5, 5)
	if e.Error() != "limit_exceeded: 5 of 5 vhosts" {
		t.Errorf("Error() = %q", e.Error())
	}
	for _, c := range []struct {
		name string
		err  error
		want *Error
	}{
		{"itself", e, e},
		{"wrapped", fmt.Errorf("creating vhost: %w", e), e},
		{"wrapped twice", fmt.Errorf("web: %w", fmt.Errorf("agent: %w", e)), e},
		{"joined", errors.Join(errors.New("other"), e), e},
		{"another error", errors.New("dial unix: no such file"), nil},
		{"nil", nil, nil},
	} {
		if got := AsError(c.err); got != c.want {
			t.Errorf("AsError(%s) = %v, want %v", c.name, got, c.want)
		}
	}
}
