// Package version holds build information, set at link time by the release
// workflow: -ldflags "-X postlock/internal/version.Version=v1.2.3".
package version

import "runtime/debug"

var (
	// Version is the release tag, or "dev" for local builds.
	Version = "dev"
	// GUI is "1" in the Windows build that runs without a console window.
	GUI = ""
)

// Website and Repo are shown in About dialogs and --help.
// scripts/set-repo.sh rewrites these placeholders.
const (
	Website = "https://postlock.onrender.com"
	Repo    = "https://github.com/YOUR_GITHUB/postlock"
)

// String returns the version plus the age library version for bug reports.
func String() string {
	s := "Postlock " + Version
	if bi, ok := debug.ReadBuildInfo(); ok {
		for _, d := range bi.Deps {
			if d.Path == "filippo.io/age" {
				s += " (age " + d.Version + ")"
			}
		}
	}
	return s
}
