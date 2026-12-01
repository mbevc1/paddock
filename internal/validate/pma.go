package validate

import "regexp"

// Only final releases match: a pre-release such as 5.2.2-rc1 is refused.
var pmaVersionPattern = regexp.MustCompile(`^(0|[1-9][0-9]{0,2})\.(0|[1-9][0-9]{0,2})\.(0|[1-9][0-9]{0,2})$`)

// PMAVersion checks a phpMyAdmin release version such as "5.2.1".
func PMAVersion(v string) error {
	if !pmaVersionPattern.MatchString(v) {
		return invalid("phpMyAdmin version %q", v)
	}
	return nil
}
