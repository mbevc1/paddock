package mariadb

import (
	"errors"
	"fmt"
	"math"
	"regexp"
	"strconv"
	"strings"
)

// Kinds of server setting.
const (
	KindBytes   = "bytes"
	KindCount   = "count"
	KindSeconds = "seconds"
	KindSwitch  = "switch"
	KindDecimal = "decimal"
)

// Setting is a server variable admins may change (§18.3). Min, Max and Step are in the
// setting's unit; a Max of 0 is worked out from the server's memory.
type Setting struct {
	Name    string
	Kind    string
	Min     float64
	Max     float64
	Step    float64
	Default string
}

const mib = 1 << 20

// Settings are the variables admins may change, all dynamic in MariaDB 10.11.
var Settings = []Setting{
	{Name: "innodb_buffer_pool_size", Kind: KindBytes, Min: 128 * mib, Step: 128 * mib, Default: "134217728"},
	{Name: "max_connections", Kind: KindCount, Min: 50, Max: 5000, Step: 1, Default: "151"},
	{Name: "max_allowed_packet", Kind: KindBytes, Min: 16 * mib, Max: 1024 * mib, Step: mib, Default: "16777216"},
	{Name: "wait_timeout", Kind: KindSeconds, Min: 60, Max: 28800, Step: 1, Default: "28800"},
	{Name: "slow_query_log", Kind: KindSwitch, Default: "OFF"},
	{Name: "long_query_time", Kind: KindDecimal, Min: 0.1, Max: 60, Default: "10"},
}

// ErrSetting marks a setting name or value the server does not take from admins.
var ErrSetting = errors.New("invalid setting")

// LookupSetting returns the setting called name.
func LookupSetting(name string) (Setting, error) {
	for _, s := range Settings {
		if s.Name == name {
			return s, nil
		}
	}
	return Setting{}, fmt.Errorf("%w: %q is not a setting Paddock manages", ErrSetting, name)
}

// MaxBufferPool is the largest buffer pool for a server with ramBytes of memory: 75 % of it,
// rounded down to the buffer pool's step.
func MaxBufferPool(ramBytes uint64) float64 {
	step := float64(128 * mib)
	return math.Max(step, math.Floor(float64(ramBytes)*0.75/step)*step)
}

// Limit returns s's largest value on a server with ramBytes of memory.
func (s Setting) Limit(ramBytes uint64) float64 {
	if s.Max == 0 {
		return MaxBufferPool(ramBytes)
	}
	return s.Max
}

// Canonical checks value for s on a server with ramBytes of memory and returns it as the SQL
// literal SET GLOBAL and the option file take: a whole number, a decimal, or ON or OFF.
func (s Setting) Canonical(value string, ramBytes uint64) (string, error) {
	bad := func(format string, args ...any) error {
		return fmt.Errorf("%w: %s %s", ErrSetting, s.Name, fmt.Sprintf(format, args...))
	}
	value = strings.TrimSpace(value)
	if s.Kind == KindSwitch {
		switch strings.ToUpper(value) {
		case "ON", "1":
			return "ON", nil
		case "OFF", "0":
			return "OFF", nil
		}
		return "", bad("is ON or OFF")
	}
	limit := s.Limit(ramBytes)
	if s.Kind == KindDecimal {
		f, err := strconv.ParseFloat(value, 64)
		if err != nil || math.IsNaN(f) || f < s.Min || f > limit {
			return "", bad("is %g to %g", s.Min, limit)
		}
		return strconv.FormatFloat(math.Round(f*1000)/1000, 'f', -1, 64), nil
	}
	n, err := strconv.ParseInt(value, 10, 64)
	if err != nil || float64(n) < s.Min || float64(n) > limit {
		return "", bad("is %s to %s", s.Format(s.Min), s.Format(limit))
	}
	if s.Step > 1 && math.Mod(float64(n), s.Step) != 0 {
		return "", bad("goes in steps of %s", s.Format(s.Step))
	}
	return strconv.FormatInt(n, 10), nil
}

// Format writes a value of s for people: bytes in MB, seconds with "s".
func (s Setting) Format(v float64) string {
	switch s.Kind {
	case KindBytes:
		return strconv.FormatFloat(v/mib, 'f', -1, 64) + " MB"
	case KindSeconds:
		return strconv.FormatFloat(v, 'f', -1, 64) + " s"
	}
	return strconv.FormatFloat(v, 'f', -1, 64)
}

var canonicalPattern = regexp.MustCompile(`^([0-9]+(\.[0-9]+)?|ON|OFF)$`)

// SetGlobal returns the statement that sets a setting, or resets it to the server's default
// when canonical is "". canonical must come from Canonical.
func SetGlobal(name, canonical string) (string, error) {
	if _, err := LookupSetting(name); err != nil {
		return "", err
	}
	switch {
	case canonical == "":
		canonical = "DEFAULT"
	case !canonicalPattern.MatchString(canonical):
		return "", fmt.Errorf("%w: value %q for %s", ErrSetting, canonical, name)
	}
	return stmts("SET GLOBAL " + name + " = " + canonical), nil
}

// SettingValues returns the query for the current value of every setting; rows are name and
// value.
func SettingValues() string {
	quoted := make([]string, len(Settings))
	for i, s := range Settings {
		quoted[i] = String(s.Name)
	}
	return stmts("SHOW GLOBAL VARIABLES WHERE Variable_name IN (" + strings.Join(quoted, ", ") + ")")
}
