package ops

import (
	"context"
	"path"
	"slices"
	"time"

	"github.com/mbevc1/paddock/internal/agent"
	"github.com/mbevc1/paddock/internal/api"
	"github.com/mbevc1/paddock/internal/state"
	"github.com/mbevc1/paddock/internal/validate"
)

// BackupRecordView is one backup of a vhost or of the server. Plan is the name of the plan
// that made it, empty for a backup by hand.
type BackupRecordView struct {
	Location   string    `json:"location"`
	Folder     string    `json:"folder"`
	Plan       string    `json:"plan,omitempty"`
	StartedAt  time.Time `json:"started_at"`
	FinishedAt time.Time `json:"finished_at,omitzero"`
	Result     string    `json:"result"`
	Error      string    `json:"error,omitempty"`
	Files      int       `json:"files"`
	Linked     int       `json:"linked"`
	Bytes      int64     `json:"bytes"`
	Size       int64     `json:"size,omitempty"`
}

// BackupItemView is a vhost, an owner's library when Library is set and VhostID is
// library-o<owner>, or the server when VhostID is "server", with the enabled plans that cover
// it, its newest backup and the time of its newest successful one.
type BackupItemView struct {
	VhostID string            `json:"vhost_id"`
	Library bool              `json:"library,omitempty"`
	Primary string            `json:"primary,omitempty"`
	Owner   string            `json:"owner,omitempty"`
	Status  state.VhostStatus `json:"status,omitempty"`
	Plans   []string          `json:"plans"`
	Last    *BackupRecordView `json:"last,omitempty"`
	LastOK  time.Time         `json:"last_ok,omitzero"`
}

// BackupStatusView is what backup.status returns. Avail and Size describe the filesystem that
// holds the location, or its nearest existing parent before the first backup creates it; both
// are 0 when neither can be read.
type BackupStatusView struct {
	BackupLocationView
	Avail uint64           `json:"avail"`
	Size  uint64           `json:"size"`
	Plans []BackupPlanView `json:"plans"`
	Items []BackupItemView `json:"items"`
}

// BackupListArgs name a vhost, an owner's library as library-o<owner>, or "server", for
// backup.list.
type BackupListArgs struct {
	VhostID string `json:"vhost_id"`
}

func registerBackupStatus(r *agent.Registry, store *state.Store, h *Host) {
	r.Register(agent.Op{Name: "backup.status", Class: agent.ClassAdmin, Root: true, Handler: func(ctx context.Context, _ *agent.Call) (any, error) {
		return backupStatus(ctx, store, h)
	}})
	// Owners see their own vhosts; admins and root any owner's, or every owner's with none named.
	r.Register(agent.Op{Name: "backup.summary", Class: agent.ClassOwner, Collab: agent.CollabFiltered, Read: true, Root: true, Handler: func(ctx context.Context, c *agent.Call) (any, error) {
		args, err := agent.DecodeArgs[VhostListArgs](c)
		if err != nil {
			return nil, err
		}
		owner := args.OwnerID
		if c.Actor != nil && c.Actor.Role == api.RoleOwner {
			owner = c.Actor.OwnerID
		}
		granted, err := grantedIDs(ctx, store, c.Actor)
		if err != nil {
			return nil, err
		}
		items, err := backupItems(ctx, store, owner, false)
		if err != nil || granted == nil {
			return items, err
		}
		out := []BackupItemView{}
		for _, it := range items {
			if !it.Library && granted(it.VhostID) {
				out = append(out, it)
			}
		}
		return out, nil
	}})
	// Owners list their own vhosts' and library's backups; admins and root list any vhost's, a
	// deleted one's by number, any library's, and the server's.
	r.Register(agent.Op{Name: "backup.list", Class: agent.ClassOwner, Collab: agent.CollabSite, Read: true, Root: true, Handler: func(ctx context.Context, c *agent.Call) (any, error) {
		args, err := agent.DecodeArgs[BackupListArgs](c)
		if err != nil {
			return nil, err
		}
		owner := c.Actor != nil && c.Actor.Role == api.RoleOwner
		item := state.ServerItem
		libOwner, isLib := parseLibraryItem(args.VhostID)
		switch {
		case args.VhostID == ServerBackupDir && owner:
			return nil, api.Errorf(api.CodeForbidden, "the server's backups are for admins")
		case args.VhostID == ServerBackupDir:
		case isLib && owner && libOwner != c.Actor.OwnerID:
			return nil, api.Errorf(api.CodeNotFound, "%s not found", args.VhostID)
		case isLib:
			item = state.LibraryItem(libOwner)
		case owner:
			sv, err := loadVhost(ctx, store, c.Actor, args.VhostID)
			if err != nil {
				return nil, err
			}
			item = state.VhostItem(sv.N)
		default:
			n, err := validate.VhostID(args.VhostID)
			if err != nil {
				return nil, invalidArg(err)
			}
			item = state.VhostItem(n)
		}
		names, err := planNames(ctx, store)
		if err != nil {
			return nil, err
		}
		list, err := store.ListBackups(ctx, item)
		if err != nil {
			return nil, err
		}
		out := make([]BackupRecordView, 0, len(list))
		for _, b := range list {
			out = append(out, recordView(b, names))
		}
		return out, nil
	}})
}

func planNames(ctx context.Context, store *state.Store) (map[int64]string, error) {
	plans, err := store.ListBackupPlans(ctx)
	if err != nil {
		return nil, err
	}
	names := make(map[int64]string, len(plans))
	for _, p := range plans {
		names[p.ID] = p.Name
	}
	return names, nil
}

func recordView(b state.Backup, plans map[int64]string) BackupRecordView {
	v := BackupRecordView{Location: b.Location, Folder: b.Folder, StartedAt: b.StartedAt, FinishedAt: b.FinishedAt,
		Result: b.Result, Error: b.Error, Files: b.Files, Linked: b.Linked, Bytes: b.Bytes, Size: b.Size}
	if b.PlanID != 0 {
		v.Plan = plans[b.PlanID]
		if v.Plan == "" {
			v.Plan = "a removed plan"
		}
	}
	return v
}

func backupStatus(ctx context.Context, store *state.Store, h *Host) (BackupStatusView, error) {
	settings, err := store.GetBackupSettings(ctx)
	if err != nil {
		return BackupStatusView{}, err
	}
	v := BackupStatusView{BackupLocationView: BackupLocationView{Location: settings.Location, FloorPct: settings.FloorPct}}
	v.Avail, v.Size = h.spaceNear(settings.Location)
	if v.Plans, err = listPlans(ctx, store, h); err != nil {
		return BackupStatusView{}, err
	}
	if v.Items, err = backupItems(ctx, store, 0, true); err != nil {
		return BackupStatusView{}, err
	}
	return v, nil
}

// backupItems lists the active and suspended vhosts and the libraries, of one owner or of all
// when owner is 0, and with server also the server, each with the enabled plans that cover it
// and its newest backups.
func backupItems(ctx context.Context, store *state.Store, owner int64, server bool) ([]BackupItemView, error) {
	plans, err := store.ListBackupPlans(ctx)
	if err != nil {
		return nil, err
	}
	names := make(map[int64]string, len(plans))
	covers := map[int][]string{}
	libCovers := map[int64][]string{}
	var serverPlans []string
	for _, p := range plans {
		names[p.ID] = p.Name
		if !p.Enabled {
			continue
		}
		if p.Server {
			serverPlans = append(serverPlans, p.Name)
		}
		vhosts, err := store.PlanVhosts(ctx, p)
		if err != nil {
			return nil, err
		}
		for _, sv := range vhosts {
			covers[sv.N] = append(covers[sv.N], p.Name)
		}
		libs, err := store.PlanLibraries(ctx, p)
		if err != nil {
			return nil, err
		}
		for _, o := range libs {
			libCovers[o] = append(libCovers[o], p.Name)
		}
	}
	owners, err := store.ListOwners(ctx)
	if err != nil {
		return nil, err
	}
	vhosts, err := store.ListVhosts(ctx, owner)
	if err != nil {
		return nil, err
	}
	items := []BackupItemView{}
	for _, sv := range vhosts {
		if sv.Status != state.VhostActive && sv.Status != state.VhostSuspended || !sv.HasFiles() {
			continue
		}
		vv, err := vhostView(ctx, store, sv)
		if err != nil {
			return nil, err
		}
		item := BackupItemView{VhostID: sv.ID, Primary: vv.Primary, Status: sv.Status, Plans: covers[sv.N]}
		if i := slices.IndexFunc(owners, func(o state.Owner) bool { return o.ID == sv.OwnerID }); i >= 0 {
			item.Owner = owners[i].Name
		}
		if err := lastBackups(ctx, store, state.VhostItem(sv.N), names, &item); err != nil {
			return nil, err
		}
		items = append(items, item)
	}
	libs, err := store.ListOwnerLibraries(ctx, owner)
	if err != nil {
		return nil, err
	}
	for _, o := range libs {
		name, err := libraryItemName(o)
		if err != nil {
			return nil, err
		}
		item := BackupItemView{VhostID: name, Library: true, Plans: libCovers[o]}
		if i := slices.IndexFunc(owners, func(x state.Owner) bool { return x.ID == o }); i >= 0 {
			item.Owner = owners[i].Name
		}
		if err := lastBackups(ctx, store, state.LibraryItem(o), names, &item); err != nil {
			return nil, err
		}
		items = append(items, item)
	}
	if server {
		item := BackupItemView{VhostID: ServerBackupDir, Plans: serverPlans}
		if err := lastBackups(ctx, store, state.ServerItem, names, &item); err != nil {
			return nil, err
		}
		items = append(items, item)
	}
	for i := range items {
		if items[i].Plans == nil {
			items[i].Plans = []string{}
		}
	}
	return items, nil
}

// lastBackups sets item's newest backup and the time of its newest successful one.
func lastBackups(ctx context.Context, store *state.Store, it state.BackupItem, plans map[int64]string, item *BackupItemView) error {
	list, err := store.ListBackups(ctx, it)
	if err != nil || len(list) == 0 {
		return err
	}
	last := recordView(list[0], plans)
	item.Last = &last
	if i := slices.IndexFunc(list, func(b state.Backup) bool { return b.Result == state.BackupOK }); i >= 0 {
		item.LastOK = list[i].FinishedAt
	}
	return nil
}

// spaceNear returns the space of the filesystem holding p, or its nearest existing parent.
func (h *Host) spaceNear(p string) (avail, size uint64) {
	for {
		if a, s, err := h.diskSpace(p); err == nil {
			return a, s
		}
		if p == "/" || p == "." {
			return 0, 0
		}
		p = path.Dir(p)
	}
}
