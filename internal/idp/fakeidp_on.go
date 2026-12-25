//go:build fakeidp

package idp

import "os"

// fakeBuild is true only in a build with the fakeidp tag.
const fakeBuild = true

// This file exists only in a build for tests and the end-to-end run. With the
// variable below set to the base address of a fake provider (package idptest),
// Default points Google and Apple at it. A release build does not contain this
// file or the name; CI checks that.

func defaultEndpoints() fixedEndpoints {
	if base := os.Getenv("TUGRA_FAKEIDP_URL"); base != "" {
		return fixedEndpoints{EndpointsAt(base, "google"), EndpointsAt(base, "apple"), EndpointsAt(base, "microsoft"), EndpointsAt(base, "github")}
	}
	return fixedEndpoints{googleEndpoints, appleEndpoints, microsoftEndpoints, githubEndpoints}
}
