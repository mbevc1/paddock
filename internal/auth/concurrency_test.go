package auth

import (
	"os"
	"strconv"
	"strings"
	"sync"
	"testing"
)

// peakKiB is the process's peak resident memory.
func peakKiB(t *testing.T) int {
	t.Helper()
	b, err := os.ReadFile("/proc/self/status")
	if err != nil {
		t.Skip("no /proc/self/status")
	}
	for _, line := range strings.Split(string(b), "\n") {
		if f := strings.Fields(line); len(f) == 3 && f[0] == "VmHWM:" {
			n, err := strconv.Atoi(f[1])
			if err != nil {
				t.Fatal(err)
			}
			return n
		}
	}
	t.Skip("no VmHWM")
	return 0
}

// Each Argon2id check takes 64 MiB, so a burst of sign-ins must not run them all at once:
// without a cap, 32 at once peak about fifteen times higher than one check does.
func TestConcurrentChecksShareFewSlots(t *testing.T) {
	VerifyDummy("warm up")
	one := peakKiB(t)
	var wg sync.WaitGroup
	for range 32 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			VerifyDummy("x")
		}()
	}
	wg.Wait()
	burst := peakKiB(t)
	t.Logf("one check peaked at %d MiB, 32 at once at %d MiB", one/1024, burst/1024)
	if burst > 5*one {
		t.Errorf("32 concurrent checks peaked at %d MiB, over five times one check's %d MiB", burst/1024, one/1024)
	}
}
