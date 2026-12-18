package state

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"slices"
	"time"
)

// Backup plan scopes: every vhost, the vhosts of chosen owners, or chosen vhosts.
const (
	ScopeAll    = "all"
	ScopeOwners = "owners"
	ScopeVhosts = "vhosts"
)

// BackupPlan is a schedule of backups (§17.3). Targets are owner IDs for ScopeOwners and vhost
// numbers for ScopeVhosts. Files and Databases choose what each vhost's backup holds; with
// neither the plan backs up no vhost. Server adds the server backup (§17.4). QueuedAt is the
// due time the plan last ran for.
type BackupPlan struct {
	ID        int64
	Name      string
	Scope     string
	Targets   []int64
	Schedule  string
	Keep      int
	Files     bool
	Databases bool
	Server    bool
	Enabled   bool
	QueuedAt  time.Time
}

func boolInt(b bool) int {
	if b {
		return 1
	}
	return 0
}

func (p BackupPlan) check() error {
	switch {
	case !p.Files && !p.Databases && !p.Server:
		return fmt.Errorf("%w: plan %s backs up nothing", ErrConflict, p.Name)
	case !slices.Contains([]string{ScopeAll, ScopeOwners, ScopeVhosts}, p.Scope):
		return fmt.Errorf("%w: plan scope %q", ErrConflict, p.Scope)
	case p.Scope == ScopeAll && len(p.Targets) > 0, p.Scope != ScopeAll && len(p.Targets) == 0:
		return fmt.Errorf("%w: plan %s of scope %s with %d targets", ErrConflict, p.Name, p.Scope, len(p.Targets))
	}
	return nil
}

// CreateBackupPlan records a plan and returns its ID. A name in use fails with ErrConflict.
func (s *Store) CreateBackupPlan(ctx context.Context, p BackupPlan) (int64, error) {
	if err := p.check(); err != nil {
		return 0, err
	}
	var id int64
	err := s.tx(ctx, func(tx *sql.Tx) error {
		res, err := tx.ExecContext(ctx, `INSERT INTO backup_plans (name, scope, schedule, keep, files, databases, server, enabled,
			queued_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`, p.Name, p.Scope, p.Schedule, p.Keep, boolInt(p.Files),
			boolInt(p.Databases), boolInt(p.Server), boolInt(p.Enabled), p.QueuedAt.UTC().Format(time.RFC3339Nano))
		if isConstraint(err) {
			return fmt.Errorf("%w: plan %s", ErrConflict, p.Name)
		}
		if err != nil {
			return err
		}
		if id, err = res.LastInsertId(); err != nil {
			return err
		}
		return setTargets(ctx, tx, id, p.Targets)
	})
	return id, err
}

// UpdateBackupPlan replaces plan p.ID's fields and targets, keeping when it last ran, except
// that a disabled plan it enables is queued at p.QueuedAt, so due times missed while it was
// off do not run.
func (s *Store) UpdateBackupPlan(ctx context.Context, p BackupPlan) error {
	if err := p.check(); err != nil {
		return err
	}
	if p.Enabled && p.QueuedAt.IsZero() {
		return errors.New("an enabled plan needs a queue time")
	}
	return s.tx(ctx, func(tx *sql.Tx) error {
		res, err := tx.ExecContext(ctx, `UPDATE backup_plans SET name = ?, scope = ?, schedule = ?, keep = ?, files = ?,
			databases = ?, server = ?, queued_at = CASE WHEN enabled = 0 AND ? = 1 THEN ? ELSE queued_at END,
			enabled = ? WHERE id = ?`, p.Name, p.Scope, p.Schedule, p.Keep, boolInt(p.Files), boolInt(p.Databases),
			boolInt(p.Server), boolInt(p.Enabled), p.QueuedAt.UTC().Format(time.RFC3339Nano), boolInt(p.Enabled), p.ID)
		if isConstraint(err) {
			return fmt.Errorf("%w: plan %s", ErrConflict, p.Name)
		}
		if err := affectedOne(res, err, fmt.Sprintf("plan %d", p.ID)); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM backup_plan_targets WHERE plan_id = ?`, p.ID); err != nil {
			return err
		}
		return setTargets(ctx, tx, p.ID, p.Targets)
	})
}

func setTargets(ctx context.Context, tx *sql.Tx, id int64, targets []int64) error {
	for _, t := range targets {
		if _, err := tx.ExecContext(ctx, `INSERT OR IGNORE INTO backup_plan_targets (plan_id, target) VALUES (?, ?)`, id, t); err != nil {
			return err
		}
	}
	return nil
}

// DeleteBackupPlan removes a plan. Its backups stay; nothing removes them on its behalf.
func (s *Store) DeleteBackupPlan(ctx context.Context, id int64) error {
	res, err := s.db.ExecContext(ctx, `DELETE FROM backup_plans WHERE id = ?`, id)
	return affectedOne(res, err, fmt.Sprintf("plan %d", id))
}

// SetBackupPlanQueued records the due time a plan last ran for.
func (s *Store) SetBackupPlanQueued(ctx context.Context, id int64, at time.Time) error {
	res, err := s.db.ExecContext(ctx, `UPDATE backup_plans SET queued_at = ? WHERE id = ?`, at.UTC().Format(time.RFC3339Nano), id)
	return affectedOne(res, err, fmt.Sprintf("plan %d", id))
}

const planColumns = `id, name, scope, schedule, keep, files, databases, server, enabled, queued_at`

// ListBackupPlans returns the plans by name.
func (s *Store) ListBackupPlans(ctx context.Context) ([]BackupPlan, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT `+planColumns+` FROM backup_plans ORDER BY name`)
	if err != nil {
		return nil, err
	}
	var out []BackupPlan
	for rows.Next() {
		p, err := scanPlan(rows)
		if err != nil {
			_ = rows.Close()
			return nil, err
		}
		out = append(out, p)
	}
	if err := rows.Close(); err != nil {
		return nil, err
	}
	for i := range out {
		if out[i].Targets, err = s.planTargets(ctx, out[i].ID); err != nil {
			return nil, err
		}
	}
	return out, nil
}

// BackupPlanByName returns one plan.
func (s *Store) BackupPlanByName(ctx context.Context, name string) (BackupPlan, error) {
	p, err := scanPlan(s.db.QueryRowContext(ctx, `SELECT `+planColumns+` FROM backup_plans WHERE name = ?`, name))
	if errors.Is(err, sql.ErrNoRows) {
		return BackupPlan{}, fmt.Errorf("%w: plan %s", ErrNotFound, name)
	}
	if err != nil {
		return BackupPlan{}, err
	}
	p.Targets, err = s.planTargets(ctx, p.ID)
	return p, err
}

func scanPlan(row interface{ Scan(...any) error }) (BackupPlan, error) {
	var p BackupPlan
	var queued string
	if err := row.Scan(&p.ID, &p.Name, &p.Scope, &p.Schedule, &p.Keep, &p.Files, &p.Databases, &p.Server, &p.Enabled, &queued); err != nil {
		return BackupPlan{}, err
	}
	var err error
	p.QueuedAt, err = parseTime(queued)
	return p, err
}

func (s *Store) planTargets(ctx context.Context, id int64) ([]int64, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT target FROM backup_plan_targets WHERE plan_id = ? ORDER BY target`, id)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []int64
	for rows.Next() {
		var t int64
		if err := rows.Scan(&t); err != nil {
			return nil, err
		}
		out = append(out, t)
	}
	return out, rows.Err()
}

// PlanLibraries returns the owners whose library plan p backs up: those of every owner, or of
// the owners it names, when it backs up files. A plan of chosen vhosts covers no library,
// since a library belongs to its owner.
func (s *Store) PlanLibraries(ctx context.Context, p BackupPlan) ([]int64, error) {
	if !p.Files {
		return nil, nil
	}
	switch p.Scope {
	case ScopeAll:
		return s.ListOwnerLibraries(ctx, 0)
	case ScopeOwners:
		var out []int64
		for _, owner := range p.Targets {
			has, err := s.HasOwnerLibrary(ctx, owner)
			if err != nil {
				return nil, err
			}
			if has {
				out = append(out, owner)
			}
		}
		slices.Sort(out)
		return out, nil
	}
	return nil, nil
}

// PlanVhosts returns the active and suspended sites a plan covers, by number; targets that
// no longer exist and redirect vhosts, which hold nothing to back up, are left out. A plan
// of neither files nor databases covers none.
func (s *Store) PlanVhosts(ctx context.Context, p BackupPlan) ([]Vhost, error) {
	if !p.Files && !p.Databases {
		return nil, nil
	}
	var all []Vhost
	switch p.Scope {
	case ScopeAll:
		vs, err := s.ListVhosts(ctx, 0)
		if err != nil {
			return nil, err
		}
		all = vs
	case ScopeOwners:
		for _, owner := range p.Targets {
			vs, err := s.ListVhosts(ctx, owner)
			if err != nil {
				return nil, err
			}
			all = append(all, vs...)
		}
	case ScopeVhosts:
		for _, n := range p.Targets {
			v, err := s.GetVhost(ctx, int(n))
			if errors.Is(err, ErrNotFound) {
				continue
			}
			if err != nil {
				return nil, err
			}
			all = append(all, v)
		}
	}
	out := slices.DeleteFunc(all, func(v Vhost) bool {
		return v.Status != VhostActive && v.Status != VhostSuspended || !v.HasFiles() || v.IsRedirect() && !p.Files
	})
	slices.SortFunc(out, func(a, b Vhost) int { return a.N - b.N })
	return out, nil
}
