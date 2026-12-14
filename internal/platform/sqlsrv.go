package platform

import (
	_ "embed"
	"fmt"
	"strings"

	"github.com/mbevc1/paddock/internal/validate"
)

// SQL Server support for PHP: Remi's sqlsrv extensions, which need Microsoft's ODBC driver
// from Microsoft's own repository.
const (
	// ODBCDriverPackage is Microsoft's ODBC driver; it installs only with ACCEPT_EULA=Y.
	ODBCDriverPackage = "msodbcsql18"
	// ODBCDriverEULA is where Microsoft publishes the driver's license terms.
	ODBCDriverEULA = "https://aka.ms/odbc18eula"
	// MicrosoftRepoFile is the dnf repository Paddock adds for the driver.
	MicrosoftRepoFile = "/etc/yum.repos.d/paddock-microsoft.repo"
	// MicrosoftKeyFile is Microsoft's package signing key, as Paddock ships it.
	MicrosoftKeyFile = "/etc/pki/rpm-gpg/RPM-GPG-KEY-paddock-microsoft"
	// MicrosoftKeyFingerprint is the key's primary fingerprint ("Microsoft (Release
	// signing)"); a test checks the shipped key against it.
	MicrosoftKeyFingerprint = "BC528686B50D79E339D3721CEB3E94ADBE1229CF"
)

// MicrosoftKey is Microsoft's package signing key, pinned in Paddock so dnf trusts no other.
//
//go:embed keys/microsoft.asc
var MicrosoftKey []byte

// MicrosoftRepo returns the dnf repository file for Microsoft's packages for this major
// version, which checks both packages and metadata against MicrosoftKeyFile only.
func (p Platform) MicrosoftRepo() []byte {
	return fmt.Appendf(nil, `# Managed by Paddock for SQL Server support; turning it off removes this file.
[paddock-microsoft]
name=Microsoft packages for SQL Server support
baseurl=https://packages.microsoft.com/rhel/%d/prod/
enabled=1
gpgcheck=1
repo_gpgcheck=1
gpgkey=file://%s
sslverify=1
`, p.Major, MicrosoftKeyFile)
}

// SQLSrvPackage returns Remi's sqlsrv package for a PHP version such as "8.3", which provides
// both sqlsrv and pdo_sqlsrv.
func (p Platform) SQLSrvPackage(version string) (string, error) {
	if err := validate.PHPVersion(version); err != nil {
		return "", err
	}
	return "php" + strings.ReplaceAll(version, ".", "") + "-php-sqlsrv", nil
}

// AvailableArgv returns the argv that prints a package when a repository offers it, and
// nothing when none does.
func (p Platform) AvailableArgv(pkg string) []string {
	return []string{dnf, "-q", "repoquery", "--available", "--latest-limit=1", pkg}
}
