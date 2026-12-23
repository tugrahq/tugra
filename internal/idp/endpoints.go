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

// appleAudience is the aud of the Apple client secret.
const appleAudience = "https://appleid.apple.com"

// EndpointsAt returns the endpoints of a provider ("google" or "apple") as the
// fake provider of package idptest serves them below base.
func EndpointsAt(base, provider string) Endpoints {
	base = strings.TrimRight(base, "/") + "/" + provider
	e := Endpoints{Issuers: []string{base}, Authorization: base + "/auth", Token: base + "/token", JWKS: base + "/keys"}
	if provider == "google" {
		if _, rest, ok := strings.Cut(base, "://"); ok {
			e.Issuers = append(e.Issuers, rest)
		}
	}
	return e
}

// hosts returns the host names (with port) that requests may go to: those of
// the token endpoint and the JWKS URI.
func (e Endpoints) hosts() []string {
	var out []string
	for _, raw := range []string{e.Token, e.JWKS} {
		if u, err := url.Parse(raw); err == nil && u.Host != "" {
			out = append(out, u.Host)
		}
	}
	return out
}
