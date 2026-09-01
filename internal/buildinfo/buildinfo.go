// Package buildinfo exposes metadata embedded into the application binary at build time.
package buildinfo

import "fmt"

// These variables are replaced by release builds through -ldflags. Their
// defaults are stable and deliberately independent of the local checkout.
var (
	version   = "dev"
	commit    = "unknown"
	buildDate = "unknown"
)

// Info is the safe subset of build metadata exposed to operators and clients.
type Info struct {
	Version   string `json:"version"`
	Commit    string `json:"commit"`
	BuildDate string `json:"build_date"`
}

// Current returns the metadata embedded in the running binary.
func Current() Info {
	return Info{Version: version, Commit: commit, BuildDate: buildDate}
}

// String formats metadata without consulting the local environment.
func (i Info) String() string {
	return fmt.Sprintf("%s commit=%s build_date=%s", i.Version, i.Commit, i.BuildDate)
}
