// Package version holds the version of the running binary.
package version

import (
	"runtime"
	"runtime/debug"
)

// Version and Commit are set at build time with
// -ldflags "-X github.com/tugrahq/tugra/internal/version.Version=1.2.3
// -X github.com/tugrahq/tugra/internal/version.Commit=<sha>".
// A build without them is a development build.
var (
	Version = "dev"
	Commit  = ""
)

// String returns the version, "dev" for a build that was not given one.
func String() string {
	if Version == "" {
		return "dev"
	}
	return Version
}

// CommitID returns the commit that the binary was built from: the one given at
// build time, else the one that the go tool recorded, else "unknown". A build
// from a tree with changes has the suffix "-dirty".
func CommitID() string {
	if Commit != "" {
		return Commit
	}
	info, ok := debug.ReadBuildInfo()
	if !ok {
		return "unknown"
	}
	revision, dirty := "", false
	for _, s := range info.Settings {
		switch s.Key {
		case "vcs.revision":
			revision = s.Value
		case "vcs.modified":
			dirty = s.Value == "true"
		}
	}
	switch {
	case revision == "":
		return "unknown"
	case dirty:
		return revision + "-dirty"
	}
	return revision
}

// GoVersion returns the version of Go that built the binary.
func GoVersion() string { return runtime.Version() }
