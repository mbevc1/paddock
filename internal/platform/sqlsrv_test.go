package platform

import (
	"bytes"
	"crypto/sha1"
	"encoding/base64"
	"encoding/hex"
	"strings"
	"testing"
)

// The shipped Microsoft key must be the one whose fingerprint is pinned: a v4 OpenPGP
// fingerprint is the SHA-1 of 0x99, the key packet's two-byte length, and the packet body.
func TestMicrosoftKeyIsPinned(t *testing.T) {
	body := pgpArmorBody(t, MicrosoftKey)
	tag, packet := firstPacket(t, body)
	if tag != 6 {
		t.Fatalf("first packet has tag %d, want a public key (6)", tag)
	}
	if packet[0] != 4 {
		t.Fatalf("key version %d, want 4", packet[0])
	}
	h := sha1.New()
	h.Write([]byte{0x99, byte(len(packet) >> 8), byte(len(packet))})
	h.Write(packet)
	if got := strings.ToUpper(hex.EncodeToString(h.Sum(nil))); got != MicrosoftKeyFingerprint {
		t.Errorf("shipped key fingerprint = %s, want %s", got, MicrosoftKeyFingerprint)
	}
}

func pgpArmorBody(t *testing.T, armored []byte) []byte {
	t.Helper()
	lines := strings.Split(strings.ReplaceAll(string(armored), "\r", ""), "\n")
	var b64 strings.Builder
	inBody := false
	for _, l := range lines {
		switch {
		case strings.HasPrefix(l, "-----BEGIN PGP PUBLIC KEY BLOCK-----"):
			inBody = false
		case !inBody && l == "":
			inBody = true
		case strings.HasPrefix(l, "=") || strings.HasPrefix(l, "-----END"):
			inBody = false
		case inBody:
			b64.WriteString(strings.TrimSpace(l))
		}
	}
	out, err := base64.StdEncoding.DecodeString(b64.String())
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// firstPacket returns the tag and body of the first OpenPGP packet, in old or new format.
func firstPacket(t *testing.T, b []byte) (int, []byte) {
	t.Helper()
	if len(b) < 2 || b[0]&0x80 == 0 {
		t.Fatal("not an OpenPGP packet")
	}
	var tag, n, hdr int
	if b[0]&0x40 != 0 {
		tag = int(b[0] & 0x3f)
		switch {
		case b[1] < 192:
			n, hdr = int(b[1]), 2
		case b[1] < 224:
			n, hdr = (int(b[1])-192)<<8+int(b[2])+192, 3
		default:
			n, hdr = int(b[2])<<24|int(b[3])<<16|int(b[4])<<8|int(b[5]), 6
		}
	} else {
		tag = int(b[0]>>2) & 0x0f
		switch b[0] & 3 {
		case 0:
			n, hdr = int(b[1]), 2
		case 1:
			n, hdr = int(b[1])<<8|int(b[2]), 3
		case 2:
			n, hdr = int(b[1])<<24|int(b[2])<<16|int(b[3])<<8|int(b[4]), 5
		default:
			t.Fatal("indeterminate packet length")
		}
	}
	return tag, b[hdr : hdr+n]
}

func TestSQLSrvPackagesAndRepo(t *testing.T) {
	p, err := ForMajor(9)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := p.SQLSrvPackage("8.4"); err != nil || got != "php84-php-sqlsrv" {
		t.Errorf("SQLSrvPackage(8.4) = %q, %v", got, err)
	}
	if _, err := p.SQLSrvPackage("8.4; rm"); err == nil {
		t.Error("an invalid version was accepted")
	}
	repo := p.MicrosoftRepo()
	for _, want := range []string{"baseurl=https://packages.microsoft.com/rhel/9/prod/\n", "gpgcheck=1\n", "repo_gpgcheck=1\n",
		"gpgkey=file://" + MicrosoftKeyFile + "\n"} {
		if !bytes.Contains(repo, []byte(want)) {
			t.Errorf("repo file lacks %q:\n%s", want, repo)
		}
	}
}
