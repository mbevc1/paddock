package validate

import (
	"errors"
	"testing"
)

func TestLogRotation(t *testing.T) {
	for _, ok := range [][2]int{{1, 1}, {30, 100}, {365, 1024}, {MaxLogKeepDays, MaxLogRotateMB}} {
		if err := LogRotation(ok[0], ok[1]); err != nil {
			t.Errorf("LogRotation(%d, %d) = %v", ok[0], ok[1], err)
		}
	}
	for _, bad := range [][2]int{{0, 100}, {MaxLogKeepDays + 1, 100}, {30, 0}, {30, MaxLogRotateMB + 1}, {30, 1025}, {-1, -1}} {
		if err := LogRotation(bad[0], bad[1]); !errors.Is(err, ErrInvalid) {
			t.Errorf("LogRotation(%d, %d) = %v, want ErrInvalid", bad[0], bad[1], err)
		}
	}
}
