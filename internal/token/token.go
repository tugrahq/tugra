// Package token issues access tokens.
package token

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"slices"
	"strings"
	"time"

	"github.com/go-jose/go-jose/v4"

	"github.com/tugrahq/tugra/internal/directory"
	"github.com/tugrahq/tugra/internal/keys"
)

// AccessLifetime is how long an access token is valid.
const AccessLifetime = 10 * time.Minute

// permissionsFor keeps the permissions that belong in a token for audience:
// Tugra's own only in tokens for the management API, so an application that
// receives a token cannot use it to manage Tugra.
func permissionsFor(audience string, all []string) []string {
	kept := make([]string, 0, len(all))
	for _, p := range all {
		if strings.HasPrefix(p, directory.ManagementPrefix) == (audience == directory.ManagementAudience) {
			kept = append(kept, p)
		}
	}
	return kept
}

// Access describes an access token of the JWT profile of RFC 9068. Empty
// fields are left out of the token, except the roles and permissions.
type Access struct {
	Subject   string // the user id, or the client id for machine tokens
	Audience  string
	ClientID  string
	SessionID string // empty for machine tokens

	// Scope is the granted scopes, separated by spaces. It is left out if empty.
	Scope string

	Email, Username, Name string
	Roles, Permissions    []string

	// RolesOnly leaves the permissions claim out, for a tenant that puts only
	// the roles into tokens. A token for the management audience keeps its
	// permissions: they are what that audience reads.
	RolesOnly bool

	// Metadata is the part of the user's metadata that the tenant puts into
	// tokens. It is left out if empty.
	Metadata map[string]any

	// AMR is how the user signed in (RFC 8176), such as pwd, or pwd, otp and
	// mfa. It is left out for a machine token.
	AMR []string

	// IDP is the external provider that signed the user in (google or apple).
	// It is left out for a password sign-in and for a machine token.
	IDP string
}

// Issuer signs access tokens with the keys of an issuer.
type Issuer struct {
	keys *keys.Store
}

// NewIssuer returns an Issuer that signs with the keys in store.
func NewIssuer(store *keys.Store) *Issuer {
	return &Issuer{keys: store}
}

// Access returns a signed token for tenant, issued by issuerURL.
func (i *Issuer) Access(ctx context.Context, tenant, issuerURL string, a Access) (string, error) {
	now := time.Now()
	claims := map[string]any{
		"iss":       issuerURL,
		"sub":       a.Subject,
		"aud":       a.Audience,
		"client_id": a.ClientID,
		"jti":       rand.Text(),
		"iat":       now.Unix(),
		"exp":       now.Add(AccessLifetime).Unix(),
		"roles":     list(a.Roles),
	}
	if !a.RolesOnly || a.Audience == directory.ManagementAudience {
		claims["permissions"] = permissionsFor(a.Audience, a.Permissions)
	}
	for name, value := range map[string]string{
		"sid": a.SessionID, "scope": a.Scope, "email": a.Email, "preferred_username": a.Username, "name": a.Name,
	} {
		if value != "" {
			claims[name] = value
		}
	}
	if len(a.Metadata) > 0 {
		claims["metadata"] = a.Metadata
	}
	if len(a.AMR) > 0 {
		claims["amr"] = a.AMR
	}
	if a.IDP != "" {
		claims["idp"] = a.IDP
	}
	return i.sign(ctx, tenant, "at+jwt", claims)
}

// Profile is what the claims of an ID token and of UserInfo say about a user.
type Profile struct {
	Subject, Email, Username, Name string
	EmailVerified                  bool
	// Phone is the phone number of the user in E.164 form, empty if there is
	// none. The claims of it are given under the scope phone only.
	Phone              string
	PhoneVerified      bool
	Roles, Permissions []string
	// RolesOnly leaves the permissions claim out.
	RolesOnly bool
	// Metadata is the part of the user's metadata that the tenant puts into
	// tokens.
	Metadata map[string]any
}

// Claims returns the claims that the granted scopes give: sub for openid, the
// profile claims for profile, the email claims for email and the phone claims
// for phone. It never holds a
// permission of Tugra itself, because these tokens are for applications.
func (p Profile) Claims(scopes []string) map[string]any {
	claims := map[string]any{"sub": p.Subject}
	if slices.Contains(scopes, "profile") {
		claims["roles"] = list(p.Roles)
		if !p.RolesOnly {
			claims["permissions"] = permissionsFor("", p.Permissions)
		}
		if p.Name != "" {
			claims["name"] = p.Name
		}
		if p.Username != "" {
			claims["preferred_username"] = p.Username
		}
		if len(p.Metadata) > 0 {
			claims["metadata"] = p.Metadata
		}
	}
	if slices.Contains(scopes, "email") && p.Email != "" {
		claims["email"] = p.Email
		claims["email_verified"] = p.EmailVerified
	}
	if slices.Contains(scopes, "phone") && p.Phone != "" {
		claims["phone_number"] = p.Phone
		claims["phone_number_verified"] = p.PhoneVerified
	}
	return claims
}

// ID describes an ID token of OpenID Connect Core. Its audience is the client
// only.
type ID struct {
	ClientID  string
	SessionID string
	// Nonce is the nonce of the authorization request, left out if empty.
	Nonce string
	// AuthTime is when the user signed in.
	AuthTime time.Time
	// AccessToken is the access token that is issued with the ID token, for
	// at_hash.
	AccessToken string
	Scopes      []string
	Profile     Profile
	// AMR is how the user signed in (RFC 8176), left out if empty.
	AMR []string
	// IDP is the external provider that signed the user in, left out if empty.
	IDP string
}

// ID returns a signed ID token for tenant, issued by issuerURL. It lives as
// long as an access token.
func (i *Issuer) ID(ctx context.Context, tenant, issuerURL string, id ID) (string, error) {
	now := time.Now()
	claims := id.Profile.Claims(id.Scopes)
	claims["iss"] = issuerURL
	claims["aud"] = id.ClientID
	claims["iat"] = now.Unix()
	claims["exp"] = now.Add(AccessLifetime).Unix()
	claims["auth_time"] = id.AuthTime.Unix()
	claims["at_hash"] = AccessTokenHash(id.AccessToken)
	if id.SessionID != "" {
		claims["sid"] = id.SessionID
	}
	if id.Nonce != "" {
		claims["nonce"] = id.Nonce
	}
	if len(id.AMR) > 0 {
		claims["amr"] = id.AMR
	}
	if id.IDP != "" {
		claims["idp"] = id.IDP
	}
	return i.sign(ctx, tenant, "JWT", claims)
}

// LogoutLifetime is how long a logout token is valid. A relying party that
// checks exp refuses an older one, so a token that was captured cannot be
// replayed later.
const LogoutLifetime = 2 * time.Minute

// Logout describes a logout token of OpenID Connect Back-Channel Logout 1.0.
type Logout struct {
	// ClientID is the audience: the relying party that is told.
	ClientID string
	// Subject is the user whose session ended and SessionID the id of that
	// session, which is the sid claim of the ID tokens of the client.
	Subject, SessionID string
}

// LogoutEvent is the key of the events claim of a logout token.
const LogoutEvent = "http://schemas.openid.net/event/backchannel-logout" // NOSONAR: a fixed identifier that the specification defines, not an address that is called

// Logout returns a signed logout token for tenant, issued by issuerURL. Its
// type is logout+jwt and it has no nonce (the specification forbids one). Every
// call makes a new jti and iat, so each attempt to deliver is a new token.
func (i *Issuer) Logout(ctx context.Context, tenant, issuerURL string, l Logout) (string, error) {
	now := time.Now()
	claims := map[string]any{
		"iss":    issuerURL,
		"aud":    l.ClientID,
		"iat":    now.Unix(),
		"exp":    now.Add(LogoutLifetime).Unix(),
		"jti":    rand.Text(),
		"sub":    l.Subject,
		"events": map[string]any{LogoutEvent: map[string]any{}},
	}
	if l.SessionID != "" {
		claims["sid"] = l.SessionID
	}
	return i.sign(ctx, tenant, "logout+jwt", claims)
}

// AccessTokenHash returns at_hash of OpenID Connect Core section 3.1.3.6: the
// left half of the SHA-256 hash of the access token, which is what an RS256
// ID token uses, as base64url.
func AccessTokenHash(accessToken string) string {
	sum := sha256.Sum256([]byte(accessToken))
	return base64.RawURLEncoding.EncodeToString(sum[:len(sum)/2])
}

func (i *Issuer) sign(ctx context.Context, tenant, typ string, claims map[string]any) (string, error) {
	payload, err := json.Marshal(claims)
	if err != nil {
		return "", err
	}
	key, err := i.keys.Signing(ctx, tenant)
	if err != nil {
		return "", err
	}
	signer, err := jose.NewSigner(
		jose.SigningKey{Algorithm: jose.RS256, Key: jose.JSONWebKey{Key: key.Private, KeyID: key.ID}},
		(&jose.SignerOptions{}).WithType(jose.ContentType(typ)))
	if err != nil {
		return "", err
	}
	signed, err := signer.Sign(payload)
	if err != nil {
		return "", err
	}
	return signed.CompactSerialize()
}

// list turns no entries into an empty JSON array instead of null.
func list(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}
