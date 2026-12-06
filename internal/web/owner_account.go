package web

import (
	"net/http"
	"strings"

	"github.com/mbevc1/paddock/internal/agent/ops"
)

const sftpPath = "/sftp"

func (s *Server) ownerAccountRoutes(rt *Router) {
	rt.Handle(Route{Method: "GET", Pattern: sftpPath, Perm: PermAccess, Handler: s.ownerAccountPage})
	// Admins manage the same account and library from the owner's page.
	for _, r := range []struct {
		base string
		perm Permission
	}{{sftpPath, PermAccess}, {"/admin/owners/{id}/sftp", PermOwners}} {
		rt.Handle(Route{Method: "POST", Pattern: r.base, Perm: r.perm, StepUp: true, Secret: true, Handler: s.createOwnerAccount})
		rt.Handle(Route{Method: "POST", Pattern: r.base + "/delete", Perm: r.perm, StepUp: true, Handler: s.deleteOwnerAccount})
		rt.Handle(Route{Method: "POST", Pattern: r.base + "/password", Perm: r.perm, StepUp: true, Secret: true, Handler: s.setOwnerAccountPassword})
		rt.Handle(Route{Method: "POST", Pattern: r.base + "/keys", Perm: r.perm, StepUp: true, Handler: s.addOwnerAccountKey})
		rt.Handle(Route{Method: "POST", Pattern: r.base + "/keys/remove", Perm: r.perm, StepUp: true, Handler: s.removeOwnerAccountKey})
		rt.Handle(Route{Method: "POST", Pattern: r.base + "/library/enable", Perm: r.perm, StepUp: true, Handler: s.enableOwnerLibrary})
		rt.Handle(Route{Method: "POST", Pattern: r.base + "/library/disable", Perm: r.perm, StepUp: true, Handler: s.disableOwnerLibrary})
	}
}

// OwnerAccountData is what the SFTP account section shows.
type OwnerAccountData struct {
	ops.OwnerAccountDetail
	Host     string
	HostKeys []ops.HostKeyView
}

// SFTPSection is the SFTP account section of a page: Base is where its forms post, and Own
// says the owner is looking at their own account.
type SFTPSection struct {
	Page Page
	Data OwnerAccountData
	Base string
	Own  bool
}

// sftpTarget returns the owner whose SFTP account a request manages and the page to return
// to: the owner page's ID on an admin route, else the session's owner. It answers the request
// and returns false for an admin acting as no owner.
func sftpTarget(w http.ResponseWriter, r *http.Request) (int64, string, bool) {
	if r.PathValue("id") != "" {
		oid, ok := pathID(r)
		if !ok {
			http.NotFound(w, r)
		}
		return oid, ownerPath(oid), ok
	}
	if oid := identityFrom(r).Actor().OwnerID; oid != 0 {
		return oid, sftpPath, true
	}
	redirectError(w, r, "/admin/owners", "Open an owner to manage their SFTP account.")
	return 0, "", false
}

// ownerAccountData loads an owner's SFTP account, with the host keys once it exists.
func (s *Server) ownerAccountData(r *http.Request, oid int64) (OwnerAccountData, error) {
	d := OwnerAccountData{Host: s.cfg.Hostname}
	if err := s.agentCall(r, "owner.account.get", ops.OwnerAccountArgs{OwnerID: oid}, &d.OwnerAccountDetail); err != nil {
		return d, err
	}
	if d.Exists {
		if err := s.agentCall(r, "host.ssh.keys", struct{}{}, &d.HostKeys); err != nil {
			s.log.Warn("reading SSH host keys failed", "err", err)
		}
	}
	return d, nil
}

func (s *Server) ownerAccountPage(w http.ResponseWriter, r *http.Request) {
	oid, _, ok := sftpTarget(w, r)
	if !ok {
		return
	}
	d, err := s.ownerAccountData(r, oid)
	if err != nil {
		s.agentFailed(w, r, "/dashboard", err)
		return
	}
	s.render(w, r, http.StatusOK, "sftp.html", Page{Title: "SFTP account", Data: d})
}

func (s *Server) createOwnerAccount(w http.ResponseWriter, r *http.Request) {
	oid, back, ok := sftpTarget(w, r)
	if !ok {
		return
	}
	args := ops.OwnerAccountArgs{OwnerID: oid, Password: r.PostFormValue("password")}
	if k := strings.TrimSpace(r.PostFormValue("key")); k != "" {
		args.Keys = []string{k}
	}
	s.startJob(w, r, "owner.account.create", args, back, back)
}

func (s *Server) deleteOwnerAccount(w http.ResponseWriter, r *http.Request) {
	s.ownerAccountJob(w, r, "owner.account.delete")
}

func (s *Server) enableOwnerLibrary(w http.ResponseWriter, r *http.Request) {
	s.ownerAccountJob(w, r, "owner.library.enable")
}

func (s *Server) disableOwnerLibrary(w http.ResponseWriter, r *http.Request) {
	s.ownerAccountJob(w, r, "owner.library.disable")
}

func (s *Server) ownerAccountJob(w http.ResponseWriter, r *http.Request, op string) {
	oid, back, ok := sftpTarget(w, r)
	if !ok {
		return
	}
	s.startJob(w, r, op, ops.OwnerAccountArgs{OwnerID: oid}, back, back)
}

func (s *Server) setOwnerAccountPassword(w http.ResponseWriter, r *http.Request) {
	oid, back, ok := sftpTarget(w, r)
	if !ok {
		return
	}
	s.ownerAccountAction(w, r, back, "owner.account.password", ops.OwnerAccountArgs{OwnerID: oid, Password: r.PostFormValue("password")}, "SFTP password changed.")
}

func (s *Server) addOwnerAccountKey(w http.ResponseWriter, r *http.Request) {
	oid, back, ok := sftpTarget(w, r)
	if !ok {
		return
	}
	args := ops.OwnerAccountKeyArgs{OwnerID: oid, PublicKey: strings.TrimSpace(r.PostFormValue("key"))}
	s.ownerAccountAction(w, r, back, "owner.account.key.add", args, "Key added.")
}

func (s *Server) removeOwnerAccountKey(w http.ResponseWriter, r *http.Request) {
	oid, back, ok := sftpTarget(w, r)
	if !ok {
		return
	}
	args := ops.OwnerAccountKeyArgs{OwnerID: oid, PublicKey: r.PostFormValue("key")}
	s.ownerAccountAction(w, r, back, "owner.account.key.remove", args, "Key removed.")
}

func (s *Server) ownerAccountAction(w http.ResponseWriter, r *http.Request, back, op string, args any, flash string) {
	if err := s.agentCall(r, op, args, nil); err != nil {
		s.agentFailed(w, r, back, err)
		return
	}
	redirectFlash(w, r, back, flash)
}
