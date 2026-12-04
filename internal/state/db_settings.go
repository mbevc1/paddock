package state

import "context"

// DBSettings returns the MariaDB settings an admin chose, by name.
func (s *Store) DBSettings(ctx context.Context) (map[string]string, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT name, value FROM db_settings`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]string{}
	for rows.Next() {
		var name, value string
		if err := rows.Scan(&name, &value); err != nil {
			return nil, err
		}
		out[name] = value
	}
	return out, rows.Err()
}

// SetDBSetting records a chosen setting, or forgets it when value is "".
func (s *Store) SetDBSetting(ctx context.Context, name, value string) error {
	if value == "" {
		_, err := s.db.ExecContext(ctx, `DELETE FROM db_settings WHERE name = ?`, name)
		return err
	}
	_, err := s.db.ExecContext(ctx, `INSERT INTO db_settings (name, value) VALUES (?, ?)
		ON CONFLICT (name) DO UPDATE SET value = excluded.value`, name, value)
	return err
}
