package web

import (
	"time"

	"github.com/mbevc1/paddock/internal/validate"
)

// Tests judge PHP retirement at a fixed date, so they do not change with the calendar.
func init() {
	validate.PHPClock = func() time.Time { return time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC) }
}
