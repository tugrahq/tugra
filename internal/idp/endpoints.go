package idp

import (
	"net/url"
	"strings"
)

// Endpoints are the addresses of one provider. The values of Google and Apple
// are constants below; a constructor takes the struct so that a test can point
// a provider at a fake.
type Endpoints struct {
	// Issuers are the accepted values of the iss claim.
	Issuers []string
	// Authorization, Token and JWKS are absolute https URLs.
	Authorization, Token, JWKS string
	// IssuerTemplate is the iss of a provider that has one issuer for each
	// directory (Microsoft): {tid} stands for the tid claim of the token. Then
	// Issuers is empty, and Authorization and Token hold {tenant}, which is
	// replaced by the tenant setting.
	IssuerTemplate string
	// API is the base URL of the API that is called with the access token
	// (GitHub), without a trailing slash.
	API string
}

var googleEndpoints = Endpoints{
	Issuers:       []string{"https://accounts.google.com", "accounts.google.com"},
	Authorization: "https://accounts.google.com/o/oauth2/v2/auth",
	Token:         "https://oauth2.googleapis.com/token",
	JWKS:          "https://www.googleapis.com/oauth2/v3/certs",
}

var appleEndpoints = Endpoints{
	Issuers:       []string{"https://appleid.apple.com"},
	Authorization: "https://appleid.apple.com/auth/authorize",
	Token:         "https://appleid.apple.com/auth/token",
	JWKS:          "https://appleid.apple.com/auth/keys",
}

var microsoftEndpoints = Endpoints{
	IssuerTemplate: "https://login.microsoftonline.com/{tid}/v2.0",
	Authorization:  "https://login.microsoftonline.com/{tenant}/oauth2/v2.0/authorize",
	Token:          "https://login.microsoftonline.com/{tenant}/oauth2/v2.0/token",
	// The keys of every directory are the ones of this document.
	JWKS: "https://login.microsoftonline.com/common/discovery/v2.0/keys",
}

var githubEndpoints = Endpoints{
	Authorization: "https://github.com/login/oauth/authorize",
	Token:         "https://github.com/login/oauth/access_token",
	API:           "https://api.github.com",
}

// appleAudience is the aud of the Apple client secret.
const appleAudience = "https://appleid.apple.com"

// EndpointsAt returns the endpoints of a provider ("google", "apple",
// "microsoft" or "github") as the fake provider of package idptest serves them
// below base.
func EndpointsAt(base, provider string) Endpoints {
	base = strings.TrimRight(base, "/") + "/" + provider
	switch provider {
	case "microsoft":
		return Endpoints{IssuerTemplate: base + "/{tid}/v2.0", Authorization: base + "/{tenant}/auth", Token: base + "/{tenant}/token", JWKS: base + "/keys"}
	case "github":
		return Endpoints{Authorization: base + "/auth", Token: base + "/token", API: base + "/api"}
	}
	e := Endpoints{Issuers: []string{base}, Authorization: base + "/auth", Token: base + "/token", JWKS: base + "/keys"}
	if provider == "google" {
		if _, rest, ok := strings.Cut(base, "://"); ok {
			e.Issuers = append(e.Issuers, rest)
		}
	}
	return e
}

// hosts returns the host names (with port) that requests may go to: those of
// the token endpoint, the JWKS URI and the API.
func (e Endpoints) hosts() []string {
	var out []string
	for _, raw := range []string{e.Token, e.JWKS, e.API} {
		if u, err := url.Parse(raw); err == nil && u.Host != "" {
			out = append(out, u.Host)
		}
	}
	return out
}
