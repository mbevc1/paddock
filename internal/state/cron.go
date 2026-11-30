package state

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
)

// CronJob runs a PHP script inside a vhost on a schedule.
type CronJob struct {
	ID       int64
	VhostN   int
	Schedule string
	Script   string
	Args     []string
	Enabled  bool
}

const cronColumns = `id, vhost_n, schedule, script, args, enabled`

func scanCronJob(row interface{ Scan(...any) error }) (CronJob, error) {
	var j CronJob
	var args string
	if err := row.Scan(&j.ID, &j.VhostN, &j.Schedule, &j.Script, &args, &j.Enabled); err != nil {
		return CronJob{}, err
	}
	if args != "" {
		j.Args = strings.Split(args, " ")
	}
	return j, nil
}

// joinArgs stores arguments space-separated; validate.CronArg admits no spaces.
func joinArgs(args []string) string { return strings.Join(args, " ") }

// CreateCronJob records a job of vhost n within its owner's limit and returns its ID.
func (s *Store) CreateCronJob(ctx context.Context, j CronJob) (int64, error) {
	var id int64
	err := s.tx(ctx, func(tx *sql.Tx) error {
		owner, err := vhostOwner(ctx, tx, j.VhostN)
		if err != nil {
			return err
		}
		if err := checkQuota(ctx, tx, owner, ResourceCronJobs); err != nil {
			return err
		}
		res, err := tx.ExecContext(ctx, `INSERT INTO cron_jobs (vhost_n, schedule, script, args, enabled, created_at)
			VALUES (?, ?, ?, ?, ?, ?)`, j.VhostN, j.Schedule, j.Script, joinArgs(j.Args), j.Enabled, s.timestamp())
		if err != nil {
			return err
		}
		id, err = res.LastInsertId()
		return err
	})
	return id, err
}

// GetCronJob returns one job.
func (s *Store) GetCronJob(ctx context.Context, id int64) (CronJob, error) {
	j, err := scanCronJob(s.db.QueryRowContext(ctx, `SELECT `+cronColumns+` FROM cron_jobs WHERE id = ?`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return CronJob{}, fmt.Errorf("%w: cron job %d", ErrNotFound, id)
	}
	return j, err
}

// ListCronJobs returns vhost n's jobs in the order they were added.
func (s *Store) ListCronJobs(ctx context.Context, n int) ([]CronJob, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT `+cronColumns+` FROM cron_jobs WHERE vhost_n = ? ORDER BY id`, n)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []CronJob
	for rows.Next() {
		j, err := scanCronJob(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, j)
	}
	return out, rows.Err()
}

// UpdateCronJob replaces a job's schedule, script, arguments and enabled flag.
func (s *Store) UpdateCronJob(ctx context.Context, j CronJob) error {
	res, err := s.db.ExecContext(ctx, `UPDATE cron_jobs SET schedule = ?, script = ?, args = ?, enabled = ? WHERE id = ?`,
		j.Schedule, j.Script, joinArgs(j.Args), j.Enabled, j.ID)
	return affectedOne(res, err, fmt.Sprintf("cron job %d", j.ID))
}

// DeleteCronJob forgets a job.
func (s *Store) DeleteCronJob(ctx context.Context, id int64) error {
	res, err := s.db.ExecContext(ctx, `DELETE FROM cron_jobs WHERE id = ?`, id)
	return affectedOne(res, err, fmt.Sprintf("cron job %d", id))
}
