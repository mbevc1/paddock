package validate

// Bounds of the site log rotation settings: a year of copies, and a log of 10 GB at most.
const (
	MaxLogKeepDays = 365
	MaxLogRotateMB = 10240
)

// LogRotation checks how many days rotated site logs are kept and the size in MB that rotates
// a log before its day is over.
func LogRotation(keepDays, rotateMB int) error {
	if keepDays < 1 || keepDays > MaxLogKeepDays {
		return invalid("logs must be kept for 1 to %d days, not %d", MaxLogKeepDays, keepDays)
	}
	if rotateMB < 1 || rotateMB > MaxLogRotateMB {
		return invalid("logs must rotate at 1 to %d MB, not %d", MaxLogRotateMB, rotateMB)
	}
	return nil
}
