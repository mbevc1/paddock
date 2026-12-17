package validate

// How Paddock talks TLS to an SMTP relay: STARTTLS on a plain connection, or TLS from the first
// byte. A relay without TLS is refused, since the login and every message would cross in clear.
const (
	MailTLSStartTLS = "starttls"
	MailTLSImplicit = "tls"
)

const (
	maxMailUsername = 255
	maxMailPassword = 256
)

// MailRelay checks an SMTP relay's settings and returns its host in lowercase ASCII and the
// sender address with its domain lowercased. The host is a name, not an address, so the relay's
// certificate can be checked against it. A password needs a username.
func MailRelay(host string, port int, tlsMode, username, password, from string) (string, string, error) {
	h, err := Domain(host)
	if err != nil {
		return "", "", invalid("relay host: %v", err)
	}
	if port < 1 || port > 65535 {
		return "", "", invalid("relay port %d is not between 1 and 65535", port)
	}
	if tlsMode != MailTLSStartTLS && tlsMode != MailTLSImplicit {
		return "", "", invalid("relay TLS mode %q is not %s or %s", tlsMode, MailTLSStartTLS, MailTLSImplicit)
	}
	if len(username) > maxMailUsername {
		return "", "", invalid("relay username longer than %d characters", maxMailUsername)
	}
	for i := 0; i < len(username); i++ {
		if username[i] <= ' ' || username[i] >= 0x7f {
			return "", "", invalid("relay username has a space or a character outside printable ASCII")
		}
	}
	if password != "" && username == "" {
		return "", "", invalid("relay password given without a username")
	}
	if len(password) > maxMailPassword {
		return "", "", invalid("relay password longer than %d bytes", maxMailPassword)
	}
	for _, r := range password {
		if r < ' ' || r == 0x7f {
			return "", "", invalid("relay password has a control character")
		}
	}
	f, err := Email(from)
	if err != nil {
		return "", "", invalid("sender address: %v", err)
	}
	return h, f, nil
}
