package state

import (
	"context"
	"database/sql"
	"strings"
)

// DBListenAddress is an address MariaDB listens on besides 127.0.0.1, with the networks the
// firewall lets reach it. A disabled one is kept but neither listened on nor open.
type DBListenAddress struct {
	Address  string   `json:"address"`
	Networks []string `json:"networks"`
	Disabled bool     `json:"disabled,omitempty"`
}

// DBListen returns the extra listen addresses, ordered by address.
func (s *Store) DBListen(ctx context.Context) ([]DBListenAddress, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT address, networks, disabled FROM db_listen ORDER BY address`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []DBListenAddress{}
	for rows.Next() {
		var a DBListenAddress
		var networks string
		if err := rows.Scan(&a.Address, &networks, &a.Disabled); err != nil {
			return nil, err
		}
		a.Networks = strings.Split(networks, ",")
		out = append(out, a)
	}
	return out, rows.Err()
}

// SetDBListen replaces the extra listen addresses.
func (s *Store) SetDBListen(ctx context.Context, addrs []DBListenAddress) error {
	return s.tx(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `DELETE FROM db_listen`); err != nil {
			return err
		}
		for _, a := range addrs {
			if _, err := tx.ExecContext(ctx, `INSERT INTO db_listen (address, networks, disabled) VALUES (?, ?, ?)`,
				a.Address, strings.Join(a.Networks, ","), a.Disabled); err != nil {
				return err
			}
		}
		return nil
	})
}
