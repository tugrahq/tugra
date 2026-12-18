// Package version holds the version of the running binary.
package version

// Version is set at build time with
// -ldflags "-X github.com/tugrahq/tugra/internal/version.Version=1.2.3".
// A build without it is a development build.
var Version = "dev"

// String returns the version, "dev" for a build that was not given one.
func String() string {
	if Version == "" {
		return "dev"
	}
	return Version
}
