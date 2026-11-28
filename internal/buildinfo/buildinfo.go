// Package buildinfo carries version information injected at link time.
package buildinfo

// Set via -ldflags "-X github.com/devpatf/ferret/internal/buildinfo.Version=…".
var (
	Version = "dev"
	Commit  = ""
	Date    = ""
)

// String returns "ferret <version> (<commit>)".
func String() string {
	s := "ferret " + Version
	if Commit != "" {
		s += " (" + Commit + ")"
	}
	return s
}
