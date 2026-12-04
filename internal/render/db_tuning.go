package render

import (
	"fmt"
	"regexp"
	"slices"
	"strings"

	"github.com/mbevc1/paddock/internal/validate"
)

// DBTuningPath holds the MariaDB settings admins chose (§18.3). paddock.cnf beside it holds
// the ones Paddock fixes.
const DBTuningPath = "/etc/my.cnf.d/paddock-tuning.cnf"

var (
	tuningName  = regexp.MustCompile(`^[a-z_]{1,64}$`)
	tuningValue = regexp.MustCompile(`^([0-9]+(\.[0-9]+)?|ON|OFF)$`)
)

// DBTuning renders the option file for settings, by name, as SET GLOBAL takes their values.
func DBTuning(settings map[string]string) (File, error) {
	names := make([]string, 0, len(settings))
	for name, value := range settings {
		if !tuningName.MatchString(name) || !tuningValue.MatchString(value) {
			return File{}, fmt.Errorf("%w: MariaDB setting %s=%q", validate.ErrInvalid, name, value)
		}
		names = append(names, name)
	}
	slices.Sort(names)
	var b strings.Builder
	b.WriteString("# Written by Paddock from the Database page's settings; edits here are overwritten.\n[mysqld]\n")
	for _, name := range names {
		fmt.Fprintf(&b, "%s=%s\n", name, settings[name])
	}
	return File{Path: DBTuningPath, Data: []byte(b.String()), Mode: fileMode}, nil
}
