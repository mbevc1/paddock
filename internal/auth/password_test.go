package auth

import (
	"bytes"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/argon2"
)

func TestPasswordHashing(t *testing.T) {
	h, err := HashPassword("correct horse battery staple")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(h, "$argon2id$v=19$m=65536,t=3,p=1$") {
		t.Errorf("hash = %q", h)
	}
	if ok, rehash, err := VerifyPassword("correct horse battery staple", h); !ok || rehash || err != nil {
		t.Errorf("verify = %v %v %v", ok, rehash, err)
	}
	if ok, _, _ := VerifyPassword("Correct horse battery staple", h); ok {
		t.Error("wrong password accepted")
	}
	old := encodeHash(argonParams{memory: 19 * 1024, time: 2, threads: 1}, []byte("0123456789abcdef"),
		derive("pw-with-old-params", []byte("0123456789abcdef"), argonParams{memory: 19 * 1024, time: 2, threads: 1}, 32))
	if ok, rehash, err := VerifyPassword("pw-with-old-params", old); !ok || !rehash || err != nil {
		t.Errorf("old parameters: ok %v rehash %v err %v", ok, rehash, err)
	}
	for _, bad := range []string{"", "plain", "$argon2i$v=19$m=1,t=1,p=1$AA$AA", "$argon2id$v=19$m=0,t=1,p=1$AAAA$AAAA", "$argon2id$v=18$m=1,t=1,p=1$AAAA$AAAA"} {
		if _, _, err := VerifyPassword("x", bad); !errors.Is(err, ErrMalformedHash) {
			t.Errorf("VerifyPassword(%q) err = %v", bad, err)
		}
	}
	VerifyDummy("anything")
}

func TestPasswordPolicy(t *testing.T) {
	if err := CheckPasswordPolicy("violet sparrow ledger", "alice"); err != nil {
		t.Error(err)
	}
	for _, tc := range []struct{ pw, user string }{
		{"short", "alice"},
		{"alicealice12", "AliceAlice12"},
		{"contortionist", "alice"},
		{"BusinessBabe", "alice"},
		{"\xff\xfe" + strings.Repeat("a", 12), "alice"},
		{strings.Repeat("a", 1025), "alice"},
	} {
		if err := CheckPasswordPolicy(tc.pw, tc.user); !errors.Is(err, ErrWeakPassword) {
			t.Errorf("CheckPasswordPolicy(%.20q) = %v", tc.pw, err)
		}
	}
}

func TestRecoveryCodes(t *testing.T) {
	codes, hashes, err := NewRecoveryCodes()
	if err != nil || len(codes) != RecoveryCodeCount || len(hashes) != RecoveryCodeCount {
		t.Fatalf("NewRecoveryCodes = %d codes, %v", len(codes), err)
	}
	seen := map[string]bool{}
	for i, c := range codes {
		if len(c) != 11 || c[5] != '-' || seen[c] {
			t.Errorf("code %q", c)
		}
		seen[c] = true
		if HashRecoveryCode(strings.ToUpper(strings.ReplaceAll(c, "-", " "))) != hashes[i] {
			t.Errorf("code %q does not match its hash when typed differently", c)
		}
	}
}

// Every byte value fed once gives each character equally often: bytes past the last whole
// multiple of the alphabet are dropped, not folded onto its first letters.
func TestRandomPasswordIsUniform(t *testing.T) {
	// The bytes past the last whole multiple of the alphabet come first, so a reader that took
	// every byte would read them and fold them onto the alphabet's first letters.
	const usable = 256 / len(passwordAlphabet) * len(passwordAlphabet)
	all := make([]byte, 0, 256)
	for i := usable; i < 256; i++ {
		all = append(all, byte(i))
	}
	for i := range usable {
		all = append(all, byte(i))
	}
	got, err := randomString(bytes.NewReader(all), passwordAlphabet, usable)
	if err != nil {
		t.Fatal(err)
	}
	counts := map[rune]int{}
	for _, c := range got {
		counts[c]++
	}
	for _, c := range passwordAlphabet {
		if counts[c] != usable/len(passwordAlphabet) {
			t.Errorf("%q appears %d times, want %d", c, counts[c], usable/len(passwordAlphabet))
		}
	}
	if p, err := RandomPassword(); err != nil || len(p) != randomPasswordLength || strings.Trim(p, passwordAlphabet) != "" {
		t.Errorf("RandomPassword = %q, %v", p, err)
	}
}

// A stored hash sets the cost of checking a password against it, so one that asks for more than
// a few times today's cost is refused as malformed rather than run.
func TestHashParametersAreBounded(t *testing.T) {
	salt := b64.EncodeToString(make([]byte, argonSaltLen))
	key := b64.EncodeToString(make([]byte, argonKeyLen))
	hash := func(m, ti, p int, s, k string) string {
		return fmt.Sprintf("$argon2id$v=%d$m=%d,t=%d,p=%d$%s$%s", argon2.Version, m, ti, p, s, k)
	}
	if _, _, _, err := decodeHash(hash(maxArgonMemoryKiB, maxArgonTime, maxArgonThreads, b64.EncodeToString(make([]byte, maxArgonSaltLen)), b64.EncodeToString(make([]byte, maxArgonKeyLen)))); err != nil {
		t.Errorf("the largest allowed hash: %v", err)
	}
	for name, h := range map[string]string{
		"memory":  hash(maxArgonMemoryKiB+1, argonIterations, argonThreads, salt, key),
		"time":    hash(argonMemoryKiB, maxArgonTime+1, argonThreads, salt, key),
		"threads": hash(argonMemoryKiB, argonIterations, maxArgonThreads+1, salt, key),
		"salt":    hash(argonMemoryKiB, argonIterations, argonThreads, b64.EncodeToString(make([]byte, maxArgonSaltLen+1)), key),
		"key":     hash(argonMemoryKiB, argonIterations, argonThreads, salt, b64.EncodeToString(make([]byte, maxArgonKeyLen+1))),
		"huge":    hash(4<<20, argonIterations, argonThreads, salt, key),
	} {
		if _, _, err := VerifyPassword("x", h); !errors.Is(err, ErrMalformedHash) {
			t.Errorf("%s: err = %v", name, err)
		}
	}
}

func TestTestHasherIsCheapAndNeverPassesForReal(t *testing.T) {
	fast := NewTestHasher()
	start := time.Now()
	h, err := fast.Hash("correct horse battery staple")
	if err != nil {
		t.Fatal(err)
	}
	if took := time.Since(start); took > 50*time.Millisecond {
		t.Errorf("a test hash took %v", took)
	}
	if ok, rehash, err := fast.Verify("correct horse battery staple", h); !ok || rehash || err != nil {
		t.Errorf("test hasher on its own hash = %v %v %v", ok, rehash, err)
	}
	if ok, rehash, _ := VerifyPassword("correct horse battery staple", h); !ok || !rehash {
		t.Errorf("real verification of a test hash = %v, rehash %v; want ok and a rehash", ok, rehash)
	}
	production, err := HashPassword("pw")
	if err != nil {
		t.Fatal(err)
	}
	if ok, _, err := fast.Verify("pw", production); !ok || err != nil {
		t.Errorf("test hasher on a real hash = %v, %v", ok, err)
	}
	fast.VerifyDummy("anything")
}
