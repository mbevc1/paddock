package web

import (
	"net/http"
	"path"
	"strings"

	"github.com/mbevc1/paddock/internal/agent/ops"
	"github.com/mbevc1/paddock/internal/state"
	"github.com/mbevc1/paddock/internal/validate"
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
		rt.Handle(Route{Method: "POST", Pattern: r.base + "/library/create", Perm: r.perm, StepUp: true, Handler: s.createOwnerLibrary})
		rt.Handle(Route{Method: "POST", Pattern: r.base + "/library/remove", Perm: r.perm, StepUp: true, Handler: s.removeOwnerLibrary})
		rt.Handle(Route{Method: "POST", Pattern: r.base + "/library/extract", Perm: r.perm, StepUp: true, Handler: s.extractIntoLibrary})
		rt.Handle(Route{Method: "POST", Pattern: r.base + "/library/export", Perm: r.perm, Handler: s.exportLibrary})
		rt.Handle(Route{Method: "POST", Pattern: r.base + "/library/archives/download", Perm: r.perm, StepUp: true, Handler: s.downloadLibraryArchive})
		rt.Handle(Route{Method: "POST", Pattern: r.base + "/library/archives/delete", Perm: r.perm, StepUp: true, Handler: s.deleteLibraryArchive})
		rt.Handle(Route{Method: "POST", Pattern: r.base + "/library/backups/restore", Perm: r.perm, StepUp: true, Handler: s.libraryBackupJob("owner.library.restore")})
		rt.Handle(Route{Method: "POST", Pattern: r.base + "/library/backups/download", Perm: r.perm, StepUp: true, Handler: s.libraryBackupJob("owner.library.backup.download")})
	}
}

// OwnerAccountData is what the SFTP account section shows.
type OwnerAccountData struct {
	ops.OwnerAccountDetail
	Host     string
	HostKeys []ops.HostKeyView
	// LibraryArchives are the archives in the library's transfer folder.
	LibraryArchives []ops.DumpFile
	// LibraryBackups are the library's finished backups, newest first; nil when they could not
	// be listed.
	LibraryBackups []LibraryBackup
	// Secret is a generated password, shown once.
	Secret *OneTimePassword
}

// LibraryBackup is one finished backup of a library, by its folder name.
type LibraryBackup struct {
	Name string
	ops.BackupRecordView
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
	if d.Library {
		if err := s.agentCall(r, "owner.library.archives.list", ops.OwnerAccountArgs{OwnerID: oid}, &d.LibraryArchives); err != nil {
			s.log.Warn("listing the library's archives failed", "owner", oid, "err", err)
		}
		d.LibraryBackups = s.libraryBackups(r, oid)
	}
	return d, nil
}

// libraryBackups lists the finished backups of an owner's library, or nil when they cannot be
// listed.
func (s *Server) libraryBackups(r *http.Request, oid int64) []LibraryBackup {
	item, err := ops.LibraryItemName(oid)
	if err != nil {
		return nil
	}
	var list []ops.BackupRecordView
	if err := s.agentCall(r, "backup.list", ops.BackupListArgs{VhostID: item}, &list); err != nil {
		s.log.Warn("listing the library's backups failed", "owner", oid, "err", err)
		return nil
	}
	out := []LibraryBackup{}
	for _, b := range list {
		if b.Result == state.BackupOK {
			out = append(out, LibraryBackup{Name: path.Base(b.Folder), BackupRecordView: b})
		}
	}
	return out
}

// libraryBackupJob runs op on the backup of the owner's library the form names.
func (s *Server) libraryBackupJob(op string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		oid, back, ok := sftpTarget(w, r)
		if !ok {
			return
		}
		s.startJob(w, r, op, ops.LibraryBackupArgs{OwnerID: oid, Backup: r.PostFormValue("backup")}, back, back)
	}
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
	password, generated, err := sftpPassword(r, strings.TrimSpace(r.PostFormValue("key")) == "")
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	args := ops.OwnerAccountArgs{OwnerID: oid, Password: password}
	if k := strings.TrimSpace(r.PostFormValue("key")); k != "" {
		args.Keys = []string{k}
	}
	if !generated {
		s.startJob(w, r, "owner.account.create", args, back, back)
		return
	}
	account, _, err := validate.OwnerAccount(oid)
	if err != nil {
		redirectError(w, r, back, err.Error())
		return
	}
	s.startJobShowingPassword(w, r, "owner.account.create", args, back, back,
		OneTimePassword{Title: "SFTP password", User: account, Password: password, Note: "Shown only once. It works once the account is created."})
}

func (s *Server) deleteOwnerAccount(w http.ResponseWriter, r *http.Request) {
	s.ownerAccountJob(w, r, "owner.account.delete")
}

func (s *Server) createOwnerLibrary(w http.ResponseWriter, r *http.Request) {
	s.ownerAccountJob(w, r, "owner.library.create")
}

func (s *Server) removeOwnerLibrary(w http.ResponseWriter, r *http.Request) {
	s.ownerAccountJob(w, r, "owner.library.remove")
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
	password, generated, err := sftpPassword(r, true)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	args := ops.OwnerAccountArgs{OwnerID: oid, Password: password}
	if !generated {
		s.ownerAccountAction(w, r, back, "owner.account.password", args, "SFTP password changed.")
		return
	}
	if err := s.agentCall(r, "owner.account.password", args, nil); err != nil {
		s.agentFailed(w, r, back, err)
		return
	}
	account, _, err := validate.OwnerAccount(oid)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	secret := &OneTimePassword{Title: "New SFTP password", User: account, Password: password, Note: "Shown only once."}
	const flash = "SFTP password changed."
	if back != sftpPath {
		d, ok := s.ownerData(w, r, oid)
		if !ok {
			return
		}
		d.SFTPSecret = secret
		s.render(w, r, http.StatusOK, "owner.html", Page{Title: d.Owner.Name, Flash: flash, Data: d})
		return
	}
	d, err := s.ownerAccountData(r, oid)
	if err != nil {
		s.agentFailed(w, r, "/dashboard", err)
		return
	}
	d.Secret = secret
	s.render(w, r, http.StatusOK, "sftp.html", Page{Title: "SFTP account", Flash: flash, Data: d})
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

func (s *Server) extractIntoLibrary(w http.ResponseWriter, r *http.Request) {
	oid, back, ok := sftpTarget(w, r)
	if !ok {
		return
	}
	args := ops.LibraryExtractArgs{OwnerID: oid, File: r.PostFormValue("file"),
		Target:  strings.Trim(strings.TrimSpace(r.PostFormValue("target")), "/"),
		Replace: r.PostFormValue("replace") != "", Unwrap: r.PostFormValue("unwrap") != ""}
	s.startJob(w, r, "owner.library.extract", args, back, back)
}

func (s *Server) exportLibrary(w http.ResponseWriter, r *http.Request) {
	s.ownerAccountJob(w, r, "owner.library.export")
}

func (s *Server) downloadLibraryArchive(w http.ResponseWriter, r *http.Request) {
	oid, back, ok := sftpTarget(w, r)
	if !ok {
		return
	}
	var meta ops.DumpFile
	f, err := s.agent.CallFile(r.Context(), "owner.library.archives.open", identityFrom(r).Actor(), "",
		ops.LibraryFileArgs{OwnerID: oid, File: r.PostFormValue("file")}, &meta)
	if err != nil {
		s.agentFailed(w, r, back, err)
		return
	}
	defer f.Close()
	serveDownload(w, r, meta, f)
}

func (s *Server) deleteLibraryArchive(w http.ResponseWriter, r *http.Request) {
	oid, back, ok := sftpTarget(w, r)
	if !ok {
		return
	}
	s.ownerAccountAction(w, r, back, "owner.library.archives.delete", ops.LibraryFileArgs{OwnerID: oid, File: r.PostFormValue("file")}, "Archive deleted.")
}
