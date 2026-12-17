package state

import "context"

// MailRelay is the SMTP relay Paddock sends mail through; an empty Host means none is set.
// TLS is "starttls" or "tls" (TLS from the first byte). From is the sender of Paddock's own
// mail, such as test messages.
type MailRelay struct {
	Host     string
	Port     int
	TLS      string
	Username string
	Password string
	From     string
}

// MailRelay returns the SMTP relay settings, password included.
func (s *Store) MailRelay(ctx context.Context) (MailRelay, error) {
	var m MailRelay
	err := s.db.QueryRowContext(ctx, `SELECT host, port, tls, username, password, sender FROM mail_relay WHERE id = 1`).
		Scan(&m.Host, &m.Port, &m.TLS, &m.Username, &m.Password, &m.From)
	return m, err
}

// SetMailRelay stores the SMTP relay settings; the caller validates them.
func (s *Store) SetMailRelay(ctx context.Context, m MailRelay) error {
	_, err := s.db.ExecContext(ctx, `UPDATE mail_relay SET host = ?, port = ?, tls = ?, username = ?, password = ?, sender = ? WHERE id = 1`,
		m.Host, m.Port, m.TLS, m.Username, m.Password, m.From)
	return err
}
