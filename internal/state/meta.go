package state

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"slices"
	"time"
)

const metaReconciledVersion = "reconciled_version"

// ReconciledVersion returns the agent version that last reconciled every vhost, or "" if none has.
func (s *Store) ReconciledVersion(ctx context.Context) (string, error) {
	var v string
	err := s.db.QueryRowContext(ctx, `SELECT value FROM agent_meta WHERE key = ?`, metaReconciledVersion).Scan(&v)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	return v, err
}

// SetReconciledVersion records the agent version that reconciled every vhost.
func (s *Store) SetReconciledVersion(ctx context.Context, version string) error {
	_, err := s.db.ExecContext(ctx, `INSERT INTO agent_meta (key, value) VALUES (?, ?)
		ON CONFLICT (key) DO UPDATE SET value = excluded.value`, metaReconciledVersion, version)
	return err
}

const metaDiskAlerts = "disk_alerts"

const metaMailAlerts = "mail_alerts"

// MailAlerts are the mail alerts raised and not yet cleared, so each is sent once.
// GatewayDownSince is zero while the gateway answers.
type MailAlerts struct {
	Relay            bool      `json:"relay,omitempty"`
	Gateway          bool      `json:"gateway,omitempty"`
	GatewayDownSince time.Time `json:"gateway_down_since,omitzero"`
	Owners           []int64   `json:"owners,omitempty"`
	Sites            []string  `json:"sites,omitempty"`
}

// Equal reports whether two sets of alerts are the same.
func (a MailAlerts) Equal(b MailAlerts) bool {
	return a.Relay == b.Relay && a.Gateway == b.Gateway && a.GatewayDownSince.Equal(b.GatewayDownSince) &&
		slices.Equal(a.Owners, b.Owners) && slices.Equal(a.Sites, b.Sites)
}

// MailAlerts returns the mail alerts raised and not yet cleared.
func (s *Store) MailAlerts(ctx context.Context) (MailAlerts, error) {
	var v string
	err := s.db.QueryRowContext(ctx, `SELECT value FROM agent_meta WHERE key = ?`, metaMailAlerts).Scan(&v)
	if errors.Is(err, sql.ErrNoRows) {
		return MailAlerts{}, nil
	}
	if err != nil {
		return MailAlerts{}, err
	}
	var a MailAlerts
	return a, json.Unmarshal([]byte(v), &a)
}

// SetMailAlerts records the mail alerts raised and not yet cleared.
func (s *Store) SetMailAlerts(ctx context.Context, a MailAlerts) error {
	v, err := json.Marshal(a)
	if err != nil {
		return err
	}
	_, err = s.db.ExecContext(ctx, `INSERT INTO agent_meta (key, value) VALUES (?, ?)
		ON CONFLICT (key) DO UPDATE SET value = excluded.value`, metaMailAlerts, string(v))
	return err
}

// DiskAlerts returns the alert level last reported for each disk, keyed by what it holds.
func (s *Store) DiskAlerts(ctx context.Context) (map[string]int, error) {
	var v string
	err := s.db.QueryRowContext(ctx, `SELECT value FROM agent_meta WHERE key = ?`, metaDiskAlerts).Scan(&v)
	if errors.Is(err, sql.ErrNoRows) {
		return map[string]int{}, nil
	}
	if err != nil {
		return nil, err
	}
	levels := map[string]int{}
	return levels, json.Unmarshal([]byte(v), &levels)
}

// SetDiskAlerts records the alert level of each disk.
func (s *Store) SetDiskAlerts(ctx context.Context, levels map[string]int) error {
	v, err := json.Marshal(levels)
	if err != nil {
		return err
	}
	_, err = s.db.ExecContext(ctx, `INSERT INTO agent_meta (key, value) VALUES (?, ?)
		ON CONFLICT (key) DO UPDATE SET value = excluded.value`, metaDiskAlerts, string(v))
	return err
}

const metaSitesMailPorts = "sites_mail_ports"

// SitesMailPorts reports whether sites' PHP may reach outside mail services, on until an admin
// turns it off.
func (s *Store) SitesMailPorts(ctx context.Context) (bool, error) {
	var v string
	err := s.db.QueryRowContext(ctx, `SELECT value FROM agent_meta WHERE key = ?`, metaSitesMailPorts).Scan(&v)
	if errors.Is(err, sql.ErrNoRows) {
		return true, nil
	}
	return v != "off", err
}

// SetSitesMailPorts records whether sites' PHP may reach outside mail services.
func (s *Store) SetSitesMailPorts(ctx context.Context, on bool) error {
	v := "off"
	if on {
		v = "on"
	}
	_, err := s.db.ExecContext(ctx, `INSERT INTO agent_meta (key, value) VALUES (?, ?)
		ON CONFLICT (key) DO UPDATE SET value = excluded.value`, metaSitesMailPorts, v)
	return err
}
