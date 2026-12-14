package ops

import (
	"context"
	"errors"
	"io"
	"io/fs"
	"os"
	"regexp"
	"strings"

	"github.com/mbevc1/paddock/internal/agent"
	"github.com/mbevc1/paddock/internal/state"
)

const (
	// frontErrorLog is the front Apache's error log, where mod_md writes; the front vhosts
	// set no log of their own.
	frontErrorLog = "/var/log/httpd/error_log"
	// certLogTail is how much of the end of the log cert.log reads.
	certLogTail  = 2 << 20
	certLogLines = 100
	maxCertLine  = 500
)

func registerCertLog(r *agent.Registry, store *state.Store, h *Host) {
	r.Register(agent.Op{Name: "cert.log", Class: agent.ClassOwner, Collab: agent.CollabSite, Read: true, Handler: func(ctx context.Context, c *agent.Call) (any, error) {
		args, err := agent.DecodeArgs[VhostIDArgs](c)
		if err != nil {
			return nil, err
		}
		sv, err := loadVhost(ctx, store, c.Actor, args.VhostID)
		if err != nil {
			return nil, err
		}
		v, err := renderedVhost(ctx, store, sv)
		if err != nil {
			return nil, err
		}
		path := h.FrontErrorLog
		if path == "" {
			path = frontErrorLog
		}
		lines, err := mdLogLines(path, append([]string{v.Primary()}, v.Aliases()...))
		if err != nil {
			return nil, h.applyFailed("reading the front error log", err)
		}
		return CertLogView{Lines: lines}, nil
	}})
}

// mdLogLines returns the last mod_md lines in the end of the log at path that name one of
// domains as a whole name, so shop.example.com does not match myshop.example.com.
func mdLogLines(path string, domains []string) ([]string, error) {
	f, err := os.Open(path) // #nosec G304 -- a fixed path, or a test's.
	if errors.Is(err, fs.ErrNotExist) {
		return []string{}, nil
	}
	if err != nil {
		return nil, err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return nil, err
	}
	start := max(fi.Size()-certLogTail, 0)
	b, err := io.ReadAll(io.NewSectionReader(f, start, fi.Size()-start))
	if err != nil {
		return nil, err
	}
	quoted := make([]string, len(domains))
	for i, d := range domains {
		quoted[i] = regexp.QuoteMeta(d)
	}
	// A dot ends a name only when no label follows it, as at the end of a sentence.
	named := regexp.MustCompile(`(^|[^A-Za-z0-9.-])(` + strings.Join(quoted, "|") + `)($|[^A-Za-z0-9.-]|\.($|[^A-Za-z0-9-]))`)
	out := []string{}
	for i, line := range strings.Split(string(b), "\n") {
		// A tail cut mid-line starts with a partial line.
		if (i == 0 && start > 0) || !strings.Contains(line, "[md:") || !named.MatchString(line) {
			continue
		}
		if len(line) > maxCertLine {
			line = strings.ToValidUTF8(line[:maxCertLine], "") + "..."
		}
		out = append(out, line)
	}
	if len(out) > certLogLines {
		out = out[len(out)-certLogLines:]
	}
	return out, nil
}
