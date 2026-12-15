package render

import (
	"fmt"
	"strings"

	"github.com/mbevc1/paddock/internal/validate"
)

// DBListenPath holds MariaDB's bind-address when an admin adds listen addresses. MariaDB reads
// /etc/my.cnf.d in byte order and keeps an option's last value, so this file must sort after
// paddock.cnf; without it, paddock.cnf's 127.0.0.1 applies.
const DBListenPath = "/etc/my.cnf.d/paddock.listen.cnf"

// DBListen renders the option file that makes MariaDB listen on 127.0.0.1 and addrs.
func DBListen(addrs []string) (File, error) {
	if len(addrs) == 0 {
		return File{}, fmt.Errorf("%w: no listen address", validate.ErrInvalid)
	}
	all := []string{"127.0.0.1"}
	for _, a := range addrs {
		canon, err := validate.DBListenAddress(a)
		if err != nil || canon != a {
			return File{}, fmt.Errorf("%w: listen address %q", validate.ErrInvalid, a)
		}
		all = append(all, a)
	}
	data := "# Written by Paddock from the Database page's listen addresses; edits here are overwritten.\n" +
		"# Read after paddock.cnf, so this bind-address replaces its 127.0.0.1.\n" +
		"[mysqld]\nbind-address=" + strings.Join(all, ",") + "\n"
	return File{Path: DBListenPath, Data: []byte(data), Mode: fileMode}, nil
}
