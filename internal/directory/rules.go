package directory

import "time"

// The value rules that the API describes in docs/openapi.json. The checks of
// this package use the same constants, so the description and the code cannot
// drift apart (internal/api has a test for each rule). Patterns are written so
// that ECMA 262 (JSON Schema) and RE2 (Go) read them the same way.
const (
	// RoleIDPattern is the form of the id of a role or a client.
	RoleIDPattern = `^[a-z0-9]([a-z0-9_.-]{0,62}[a-z0-9])?$`
	// PermissionPattern is the form of the name of an application permission.
	PermissionPattern = `^[a-z0-9_.:-]{1,128}$`

	// NoControlPattern is text without control characters, which is what a name
	// may hold (unicode.IsControl: the C0 and C1 controls and DEL).
	NoControlPattern = `^[^\x00-\x1f\x7f-\x9f]*$`

	MaxName = maxName
	// MaxPermission is the longest name of a permission, in characters.
	MaxPermission    = 128
	MaxAudience      = maxAudience
	MaxMetadataBytes = maxMetadataBytes
	MaxMetadataKeys  = maxMetadataKeys
	// MaxMetadataKeyLength is in characters.
	MaxMetadataKeyLength = maxMetadataKeyLength
	MaxPageTitle         = maxPageTitle
	MaxURIs              = maxURIs
	MaxURI               = maxURI
	MinPassword          = minPassword
	MinAdminPassword     = minAdminPassword
	MaxPasswordBytes     = maxPasswordBytes
)

// Limits of the lifetimes in the settings of a tenant, in seconds.
const (
	MinRefreshIdleSeconds = int64(minRefreshIdle / time.Second)
	MaxRefreshMaxSeconds  = int64(maxRefreshMax / time.Second)
	MinInvitationSeconds  = int64(MinInvitationTTL / time.Second)
	MaxInvitationSeconds  = int64(MaxInvitationTTL / time.Second)
)

// Grants are the grant types that a client may be allowed.
var Grants = []string{GrantAuthorizationCode, GrantClientCredentials, GrantDirectSignIn, GrantRefreshToken}
