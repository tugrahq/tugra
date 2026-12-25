//go:build !fakeidp

package idp

// fakeBuild is true only in a build with the fakeidp tag.
const fakeBuild = false

// defaultEndpoints are the constants. A normal build has no other way.
func defaultEndpoints() fixedEndpoints {
	return fixedEndpoints{googleEndpoints, appleEndpoints, microsoftEndpoints, githubEndpoints}
}
