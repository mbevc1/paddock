package ops

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"strings"
)

const (
	setsebool = "/usr/sbin/setsebool"
	// sendmailBoolean holds httpd_can_sendmail's current value as "<current> <pending>".
	sendmailBoolean = "/sys/fs/selinux/booleans/httpd_can_sendmail"
)

// reconcileSendmail turns on httpd_can_sendmail, which lets PHP in httpd_t reach mail ports, so
// sites can use outside mail services on 465 and 587; Paddock's firewall still refuses 25. It
// sets the boolean only when it is off, since setsebool -P rebuilds the policy.
func reconcileSendmail(ctx context.Context, h *Host, res *ReconcileResult) error {
	data, err := os.ReadFile(h.FS.hostPath(sendmailBoolean))
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if strings.HasPrefix(string(data), "1") {
		return nil
	}
	if err := h.run(ctx, setsebool, "-P", "httpd_can_sendmail", "on"); err != nil {
		return h.applyFailed("turning on SELinux boolean httpd_can_sendmail", err)
	}
	res.Changed = append(res.Changed, "SELinux boolean httpd_can_sendmail")
	return nil
}
