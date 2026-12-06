// Package validate checks every name, path, domain, and version before it reaches a
// template, a command, or SQL. Validators return canonical values; callers use those, not
// the raw input.
package validate

import (
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

// ErrInvalid wraps every validation failure.
var ErrInvalid = errors.New("invalid argument")

func invalid(format string, args ...any) error {
	return fmt.Errorf("%w: %s", ErrInvalid, fmt.Sprintf(format, args...))
}

const (
	// MaxVhostNumber is the largest vhost number; the backend address has 16 bits for it.
	MaxVhostNumber = 65535
	// VhostUIDBase plus the vhost number is the vhost user's UID and GID. It lies above
	// SUB_UID_MAX and SUB_GID_MAX (600100000 by default), so useradd never hands out a
	// subordinate ID range that could map vhost IDs in a user namespace.
	VhostUIDBase = 1_000_000_000
	// OwnerUIDBase plus the owner ID is the owner account's UID and GID (§19.1), above the
	// vhost IDs and the subordinate ID pool alike.
	OwnerUIDBase = 1_000_100_000
	// MaxOwnerAccountID is the largest owner ID with an account; its name has five digits.
	MaxOwnerAccountID = 99999
	// LibraryProjectBase plus the owner ID is the XFS project of the owner's library (§19.3),
	// above every vhost number.
	LibraryProjectBase = 100_000
	// MaxDatabaseName is the longest database name Paddock creates.
	MaxDatabaseName = 32
)

var (
	vhostIDPattern      = regexp.MustCompile(`^v[0-9]{5}$`)
	dbSuffixPattern     = regexp.MustCompile(`^[a-z0-9]{1,20}$`)
	dbUserSuffixPattern = regexp.MustCompile(`^[a-z0-9]{1,8}$`)
)

// VhostID checks an ID such as "v00012" and returns its vhost number.
func VhostID(id string) (int, error) {
	if !vhostIDPattern.MatchString(id) {
		return 0, invalid("vhost ID %q must match v plus five digits", id)
	}
	n, _ := strconv.Atoi(id[1:])
	if n < 1 || n > MaxVhostNumber {
		return 0, invalid("vhost ID %q out of range", id)
	}
	return n, nil
}

// VhostNumber checks a vhost number and returns its ID.
func VhostNumber(n int) (string, error) {
	if n < 1 || n > MaxVhostNumber {
		return "", invalid("vhost number %d out of range 1 to %d", n, MaxVhostNumber)
	}
	return fmt.Sprintf("v%05d", n), nil
}

// OwnerAccount returns the name and UID of an owner's SFTP account, such as o00003 and
// 1000100003 for owner 3.
func OwnerAccount(ownerID int64) (string, int, error) {
	if ownerID < 1 || ownerID > MaxOwnerAccountID {
		return "", 0, invalid("owner %d cannot have an account: accounts take owner IDs 1 to %d", ownerID, MaxOwnerAccountID)
	}
	return fmt.Sprintf("o%05d", ownerID), OwnerUIDBase + int(ownerID), nil
}

// OwnerLibrary returns the folder of an owner's library below /srv/www and its XFS project,
// such as lib/o00003 and 100003 for owner 3.
func OwnerLibrary(ownerID int64) (string, int, error) {
	account, _, err := OwnerAccount(ownerID)
	if err != nil {
		return "", 0, err
	}
	return "lib/" + account, LibraryProjectBase + int(ownerID), nil
}

// OwnerID checks an owner ID. Owner IDs appear in slice names, so they must be positive.
func OwnerID(id int64) error {
	if id < 1 {
		return invalid("owner ID %d must be positive", id)
	}
	return nil
}

// DatabaseName checks a database suffix and returns "<vhost id>_<suffix>".
func DatabaseName(vhostID, suffix string) (string, error) {
	if _, err := VhostID(vhostID); err != nil {
		return "", err
	}
	if !dbSuffixPattern.MatchString(suffix) {
		return "", invalid("database suffix %q must be 1 to 20 lowercase letters or digits", suffix)
	}
	name := vhostID + "_" + suffix
	if len(name) > MaxDatabaseName {
		return "", invalid("database name %q longer than %d characters", name, MaxDatabaseName)
	}
	return name, nil
}

// DBUserName checks an extra DB user suffix and returns "<vhost id>_<suffix>".
func DBUserName(vhostID, suffix string) (string, error) {
	if _, err := VhostID(vhostID); err != nil {
		return "", err
	}
	if !dbUserSuffixPattern.MatchString(suffix) {
		return "", invalid("DB user suffix %q must be 1 to 8 lowercase letters or digits", suffix)
	}
	return vhostID + "_" + suffix, nil
}

// PHPRelease is a supported PHP version and the last day upstream fixes security issues in
// it: 31 December four years after its first release, by php.net's rule from 8.1 on.
type PHPRelease struct {
	Version     string
	SecurityEnd string // YYYY-MM-DD
}

// PHPReleases are the PHP versions Paddock supports, oldest first: each is a Remi package set
// (phpNN-php-*) that an admin may install. It is the only list of them.
var PHPReleases = []PHPRelease{
	{"8.2", "2026-12-31"},
	{"8.3", "2027-12-31"},
	{"8.4", "2028-12-31"},
	{"8.5", "2029-12-31"},
}

// PHPVersions are the versions of PHPReleases.
var PHPVersions = func() []string {
	out := make([]string, len(PHPReleases))
	for i, r := range PHPReleases {
		out[i] = r.Version
	}
	return out
}()

// PHPVersionList names the supported versions for messages, for example "8.2, 8.3, 8.4, 8.5".
func PHPVersionList() string { return strings.Join(PHPVersions, ", ") }

// PHPClock gives the time retirement is judged at; tests replace it.
var PHPClock = time.Now

// PHPSecurityEnd returns the last day of security fixes for a listed version, or "".
func PHPSecurityEnd(v string) string {
	for _, r := range PHPReleases {
		if r.Version == v {
			return r.SecurityEnd
		}
	}
	return ""
}

// PHPRetired reports whether a listed version is past its security end, in UTC. A vhost on a
// retired version keeps running and can switch away, and an admin can still remove it or
// repair its install, but it cannot be installed anew or chosen for a vhost. A version leaves
// PHPReleases only once no server has it installed.
func PHPRetired(v string) bool {
	end := PHPSecurityEnd(v)
	return end != "" && PHPClock().UTC().Format(time.DateOnly) > end
}

// CurrentPHPVersions returns the listed versions that are not retired, oldest first.
func CurrentPHPVersions() []string {
	var out []string
	for _, v := range PHPVersions {
		if !PHPRetired(v) {
			out = append(out, v)
		}
	}
	return out
}

// PHPVersion checks a PHP version such as "8.3".
func PHPVersion(v string) error {
	if !slices.Contains(PHPVersions, v) {
		return invalid("PHP version %q must be one of %s", v, PHPVersionList())
	}
	return nil
}

// PHP limit bounds. Uploads stay under Apache's default 1 GiB request body, and the
// execution time under the 300 s request_terminate_timeout of every FPM pool.
const (
	MinPHPMemoryMB  = 32
	MaxPHPUploadMB  = 512
	MaxPHPExecution = 300
)

// PHPLimits checks a vhost's PHP memory limit (at most memoryCapMB, the owner's memory
// limit), upload size, and execution time in seconds.
func PHPLimits(memoryMB, uploadMB, executionS, memoryCapMB int) error {
	if memoryMB < MinPHPMemoryMB || memoryMB > memoryCapMB {
		return invalid("PHP memory limit %d MB must be between %d and %d", memoryMB, MinPHPMemoryMB, memoryCapMB)
	}
	if uploadMB < 1 || uploadMB > MaxPHPUploadMB {
		return invalid("upload size %d MB must be between 1 and %d", uploadMB, MaxPHPUploadMB)
	}
	if executionS < 1 || executionS > MaxPHPExecution {
		return invalid("execution time %d s must be between 1 and %d", executionS, MaxPHPExecution)
	}
	return nil
}

var usernamePattern = regexp.MustCompile(`^[a-z][a-z0-9._-]{2,31}$`)

// Username checks a panel username: 3 to 32 characters, lowercase, starting with a letter.
func Username(name string) error {
	if !usernamePattern.MatchString(name) {
		return invalid("username %q must be 3 to 32 lowercase letters, digits, or ._- and start with a letter", name)
	}
	return nil
}

var transferFilePattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,99}\.(zip|tar|tar\.gz|tgz|tar\.bz2)$`)

// TransferFile checks the name of a site archive in a vhost's transfer directory.
func TransferFile(name string) error {
	if !transferFilePattern.MatchString(name) {
		return invalid("archive %q: use letters, digits, ., _ and - ending in .zip, .tar, .tar.gz, .tgz or .tar.bz2", name)
	}
	return nil
}

var dumpFilePattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,99}\.(sql|sql\.gz|sql\.bz2|zip)$`)

// DumpFile checks the name of a database dump in a vhost's dumps directory: a plain name
// ending in .sql, .sql.gz, .sql.bz2 or .zip, so it cannot reach another directory or start
// with a dot.
func DumpFile(name string) error {
	if !dumpFilePattern.MatchString(name) {
		return invalid("dump %q must be a name of letters, digits, or ._- ending in .sql, .sql.gz, .sql.bz2 or .zip", name)
	}
	return nil
}

const maxDisplayName = 64

// DisplayName checks a human-readable name such as an owner's: 1 to 64 characters of valid
// UTF-8 without control characters or surrounding spaces.
func DisplayName(name string) error {
	if name == "" || utf8.RuneCountInString(name) > maxDisplayName || !utf8.ValidString(name) {
		return invalid("name must be 1 to %d characters of UTF-8", maxDisplayName)
	}
	if strings.TrimSpace(name) != name {
		return invalid("name must not start or end with spaces")
	}
	for _, r := range name {
		if unicode.IsControl(r) {
			return invalid("name must not contain control characters")
		}
	}
	return nil
}

const (
	minAccessPassword = 12
	maxAccessPassword = 128
)

// AccessPassword checks an SFTP password: 12 to 128 printable ASCII characters
// without ":", which chpasswd uses as its separator. Errors never quote the password.
func AccessPassword(pw string) error {
	if len(pw) < minAccessPassword || len(pw) > maxAccessPassword {
		return invalid("password must be %d to %d characters", minAccessPassword, maxAccessPassword)
	}
	for i := 0; i < len(pw); i++ {
		if pw[i] < 0x20 || pw[i] > 0x7e || pw[i] == ':' {
			return invalid("password must be printable ASCII without ':'")
		}
	}
	return nil
}
