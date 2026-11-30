package buildinfo

import "fmt"

// These variables are populated at link time via -ldflags -X.
var (
	Version = "dev"
	Commit  = "none"
	Date    = "unknown"
)

// Summary returns a human-readable version line for `suture --version`.
func Summary() string {
	if Commit == "none" && Date == "unknown" {
		return Version
	}
	return fmt.Sprintf("%s (commit %s, built %s)", Version, Commit, Date)
}

// UserAgent returns the HTTP User-Agent header sent when fetching advisory feeds.
func UserAgent() string {
	return "suture/" + Version
}
