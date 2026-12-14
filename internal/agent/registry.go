// Package agent implements the root agent: the Unix socket server, caller checks, operation
// dispatch, audit, and background jobs.
package agent

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"

	"github.com/mbevc1/paddock/internal/api"
)

// Collab says what a collaborator, an owner's user other than the primary user, may do with an
// owner operation. Every owner operation states one, so a new operation is refused to
// collaborators only by choice.
type Collab int

// Collaborator rules.
const (
	collabUnset Collab = iota
	// CollabNo refuses collaborators.
	CollabNo
	// CollabSite allows collaborators on a vhost granted to them, named by the arguments'
	// vhost_id, or account for an access account's keys.
	CollabSite
	// CollabAny allows collaborators: the operation names no vhost and shows nothing of the
	// owner's other vhosts.
	CollabAny
	// CollabFiltered allows collaborators: the handler leaves out vhosts not granted to them.
	CollabFiltered
)

// Class says who may call an operation (§4).
type Class int

// Operation classes.
const (
	// ClassOwner operations run on behalf of a web user; handlers scope them to the actor.
	ClassOwner Class = iota + 1
	// ClassAdmin operations need an admin actor with a fresh, agent-verified TOTP code or an
	// open admin window.
	ClassAdmin
	// ClassGate operations verify a credential for any user ID; only the web process or root
	// may call them.
	ClassGate
	// ClassSystem operations serve the web process itself, never on behalf of a user.
	ClassSystem
	// ClassRoot operations are root CLI commands, such as adding an admin.
	ClassRoot
)

func (c Class) String() string {
	switch c {
	case ClassOwner:
		return "owner"
	case ClassAdmin:
		return "admin"
	case ClassGate:
		return "gate"
	case ClassSystem:
		return "system"
	case ClassRoot:
		return "root"
	}
	return fmt.Sprintf("Class(%d)", int(c))
}

// Call is one authorized invocation handed to a handler.
type Call struct {
	Op        string
	Actor     *api.Actor
	CallerUID uint32
	Args      json.RawMessage
}

// Handler performs an operation and returns its JSON-encodable result. Errors that are not
// *api.Error reach the caller as "internal" without detail.
type Handler func(ctx context.Context, c *Call) (any, error)

// FileResult is a handler result that hands the caller an open file, read-only, along with
// Meta as the JSON result. The server closes its copy once the response is sent.
type FileResult struct {
	File *os.File
	Meta any
}

// Op describes one registered operation.
type Op struct {
	Name    string
	Class   Class
	Handler Handler
	// Long operations run as background jobs; the caller receives a job ID.
	Long bool
	// Root lets root call an owner or admin operation too, with no actor and no TOTP code, so
	// the root CLI and the panel share one operation.
	Root bool
	// Secrets lists argument names to redact from the audit log, on top of the defaults.
	Secrets []string
	// Quiet operations leave no audit entry: they only read, repeatedly, where an audited
	// operation started the reading.
	Quiet bool
	// Read owner operations change nothing and hand out no file, so an admin who is not
	// acting as an owner may run them without the admin gate.
	Read bool
	// Collab is what collaborators may do with an owner operation.
	Collab Collab
}

// Registry maps operation names to their descriptions.
type Registry struct {
	ops map[string]Op
}

// NewRegistry returns an empty registry.
func NewRegistry() *Registry { return &Registry{ops: map[string]Op{}} }

// Register adds an operation. It panics on a duplicate name or missing class or handler,
// since those are programming errors caught at startup.
func (r *Registry) Register(op Op) {
	if op.Name == "" || op.Handler == nil || op.Class < ClassOwner || op.Class > ClassRoot {
		panic(fmt.Sprintf("agent: incomplete operation %q", op.Name))
	}
	if op.Root && op.Class != ClassOwner && op.Class != ClassAdmin {
		panic(fmt.Sprintf("agent: operation %q of class %s cannot take root as well", op.Name, op.Class))
	}
	if op.Read && op.Class != ClassOwner {
		panic(fmt.Sprintf("agent: operation %q of class %s cannot be marked read", op.Name, op.Class))
	}
	if (op.Class == ClassOwner) != (op.Collab != collabUnset) {
		panic(fmt.Sprintf("agent: operation %q of class %s needs a collaborator rule exactly when it is an owner operation", op.Name, op.Class))
	}
	if op.Quiet && op.Long {
		panic(fmt.Sprintf("agent: operation %q cannot be both quiet and long", op.Name))
	}
	if _, dup := r.ops[op.Name]; dup {
		panic(fmt.Sprintf("agent: operation %q registered twice", op.Name))
	}
	r.ops[op.Name] = op
}

// Lookup returns a registered operation.
func (r *Registry) Lookup(name string) (Op, bool) {
	op, ok := r.ops[name]
	return op, ok
}

// DecodeArgs decodes c.Args into T, rejecting unknown fields and trailing data.
func DecodeArgs[T any](c *Call) (T, error) {
	var v T
	if len(c.Args) == 0 {
		return v, api.Errorf(api.CodeInvalidArgument, "arguments missing")
	}
	dec := json.NewDecoder(bytes.NewReader(c.Args))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&v); err != nil {
		return v, api.Errorf(api.CodeInvalidArgument, "arguments do not match %s", c.Op)
	}
	if dec.More() {
		return v, api.Errorf(api.CodeInvalidArgument, "arguments do not match %s", c.Op)
	}
	return v, nil
}
