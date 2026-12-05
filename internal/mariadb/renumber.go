package mariadb

import (
	"bytes"
	"fmt"
	"io"

	"github.com/mbevc1/paddock/internal/validate"
)

// Renumber returns r with the quoted identifiers of vhost oldID's databases and DB users, such
// as `v00012_app` and the definer `v00012`@`localhost`, renamed to newID's. A dump names them
// in view bodies and DEFINER clauses, which must name the new ones once a vhost is imported
// under another number. Only a backtick, the ID and then "_" or a backtick match, so a bare
// ID is left alone; row data holding that exact backticked form is renamed too.
func Renumber(r io.Reader, oldID, newID string) (io.Reader, error) {
	if _, err := validate.VhostID(oldID); err != nil {
		return nil, err
	}
	if _, err := validate.VhostID(newID); err != nil {
		return nil, err
	}
	return &renumberer{r: r, old: []byte("`" + oldID), new: []byte("`" + newID)}, nil
}

type renumberer struct {
	r        io.Reader
	old, new []byte
	// pending holds bytes read but not yet returned; its last len(old) bytes may begin a
	// match that the next read completes.
	pending []byte
	out     []byte
	eof     bool
}

func (n *renumberer) Read(p []byte) (int, error) {
	for len(n.out) == 0 {
		if n.eof {
			if len(n.pending) == 0 {
				return 0, io.EOF
			}
			n.out, n.pending = n.pending, nil
			break
		}
		buf := make([]byte, 32<<10)
		k, err := n.r.Read(buf)
		n.pending = append(n.pending, buf[:k]...)
		switch {
		case err == io.EOF:
			n.eof = true
		case err != nil:
			return 0, fmt.Errorf("reading the dump: %w", err)
		}
		// A match needs the byte after the ID, so the last len(old) bytes wait for the next
		// read; at the end of the dump they cannot match and are returned as they are.
		end := len(n.pending) - len(n.old)
		for i := 0; i < end; i++ {
			if bytes.HasPrefix(n.pending[i:], n.old) {
				if c := n.pending[i+len(n.old)]; c == '_' || c == '`' {
					copy(n.pending[i:], n.new)
				}
			}
		}
		if end > 0 {
			n.out = append(n.out, n.pending[:end]...)
			n.pending = append([]byte(nil), n.pending[end:]...)
		}
	}
	k := copy(p, n.out)
	n.out = n.out[k:]
	return k, nil
}
