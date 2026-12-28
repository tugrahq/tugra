// Package idp is the OpenID Connect client of Tugra for the identity providers
// that people sign in with: Google, Apple and Microsoft, GitHub (OAuth 2.0 only,
// no ID token) and the generic providers of an administrator. It builds the authorization URL,
// exchanges the code for an ID token and validates the token. It does not
// touch the database and does not know tenants: the flow lives in another
// package and passes in the settings of one tenant.
//
// The endpoints of the providers are constants of this package. No setting,
// request or file can name another URL; only the Endpoints value given to a
// constructor (tests) and the fakeidp build tag can.
package idp

import (
	"context"
	"errors"
	"net/http"
	"time"
)

// Errors of the provider layer. Anything the provider said stays out of them:
// they are safe to log.
var (
	// ErrUnavailable means the provider or the network failed: no answer, a
	// timeout, a 5xx, a redirect, a body that is too large or not JSON, or keys
	// that cannot be had. The person can try again.
	ErrUnavailable = errors.New("idp: provider unavailable")
	// ErrInvalidToken means the ID token is wrong in any way: signature,
	// algorithm, claims, nonce, or no token at all.
	ErrInvalidToken = errors.New("idp: invalid id token")
	// ErrBadClient means the provider refused the client credentials
	// (invalid_client, unauthorized_client). It is a configuration error of the
	// tenant, not of the person.
	ErrBadClient = errors.New("idp: client credentials refused")
	// ErrBadGrant means the provider refused the code (expired, used, wrong
	// redirect URI or PKCE verifier).
	ErrBadGrant = errors.New("idp: authorization code refused")
	// ErrInvalidKey means the Apple private key is not a PKCS#8 EC P-256 key.
	ErrInvalidKey = errors.New("idp: the private key is not valid")
)

// Provider is one identity provider.
type Provider interface {
	// Name is "google", "apple", "microsoft" or "github".
	Name() string
	// ProvesAuthTime says whether the provider can be held to say when the
	// person signed in: it takes max_age and puts auth_time in the ID token
	// (generic providers and Microsoft). Claims.AuthTime means something only then.
	ProvesAuthTime() bool
	// ResponseMode is "query" (the callback is a GET) or "form_post" (a POST).
	ResponseMode() string
	// AuthURL is the address to send the browser to. It starts with the fixed
	// authorization endpoint of the provider.
	AuthURL(p AuthParams) string
	// Exchange sends the code to the token endpoint of the provider and returns
	// the validated claims of the ID token. verifier is the PKCE code verifier
	// (ignored by a provider that does not use PKCE) and nonce the value sent in
	// the authorization request; a token with another nonce is refused.
	Exchange(ctx context.Context, cfg ClientConfig, code, redirectURI, verifier, nonce string) (Claims, error)
	// VerifyIDToken validates an ID token that a native app got from the SDK of
	// the provider, without any request to the token endpoint: signature by the
	// keys of the provider, iss, exp, iat, nbf, and aud and azp against
	// cfg.ClientID and cfg.AdditionalClientIDs (OpenID Connect Core 3.1.3.7).
	// nonce is the value that Tugra issued for this sign-in. It is required, and
	// the token has to carry it: as it is, or for Apple also as its SHA-256 in
	// lower-case hex, which is what the SDK of Apple is given to send. It does
	// not check that the token was seen before: that is for the caller.
	VerifyIDToken(ctx context.Context, cfg ClientConfig, idToken, nonce string) (Claims, error)
}

// AuthParams are the values of an authorization request.
type AuthParams struct {
	ClientID, RedirectURI, State, Nonce string
	// CodeChallenge is the S256 challenge of the PKCE verifier.
	CodeChallenge string
	// Reauth asks the provider to make the person sign in again. Generic
	// providers and Microsoft get prompt=login and max_age=0, Google and GitHub
	// only show the account chooser, and Apple has no parameter at all.
	Reauth bool
	// MicrosoftTenant is the tenant setting of Microsoft: it is in the address
	// of the authorization endpoint. Other providers ignore it.
	MicrosoftTenant string
}

// ClientConfig is what one tenant has configured for a provider, decrypted.
type ClientConfig struct {
	ClientID string
	// AdditionalClientIDs are more audiences that VerifyIDToken accepts: the
	// Android and iOS client ids of Google, the bundle id of an iOS app of
	// Apple. The code exchange does not use them.
	AdditionalClientIDs []string
	// ClientSecret is the Google client secret.
	ClientSecret []byte
	// TeamID, KeyID and PrivateKey (PKCS#8 PEM of the .p8 file) make the Apple
	// client secret.
	TeamID, KeyID string
	PrivateKey    []byte
	// MicrosoftTenant is common, organizations, consumers or the id of one
	// directory (Microsoft). The ID token has to come from such a directory.
	MicrosoftTenant string
}

// Claims are the claims of a validated ID token that Tugra uses.
type Claims struct {
	Subject string
	// Email is normalized like every address in Tugra. It is empty when the
	// token has none.
	Email string
	// Name is the display name from the signed token (Google). Apple's name is
	// not in the token, see ParseAppleUser.
	Name string
	// EmailVerified is true only for the boolean true or the string "true".
	EmailVerified bool
	// PrivateEmail is Apple's is_private_email, read the same way.
	PrivateEmail bool
	// HostedDomain is the hd claim of Google: the Google Workspace domain of the
	// account, lower case. It is empty for a consumer account and for Apple.
	HostedDomain string
	// AuthTime is the auth_time of the token: when the person signed in at the
	// provider. It is zero when the token has none that can be read.
	AuthTime time.Time
	// Expires is the exp of the token: when it stops being valid, before the
	// clock skew that the checks allow.
	Expires time.Time
}

// Registry finds a provider by name.
type Registry interface {
	Provider(name string) (Provider, bool)
}

// Observer is told how long a request to a provider took. endpoint is "token"
// or "jwks".
type Observer func(provider, endpoint string, d time.Duration)

// Option changes how a provider is built.
type Option func(*options)

type options struct {
	observer Observer
	now      func() time.Time
}

// WithObserver reports the duration of every request to the provider.
func WithObserver(o Observer) Option { return func(op *options) { op.observer = o } }

// WithClock replaces the clock, for tests.
func WithClock(now func() time.Time) Option { return func(op *options) { op.now = now } }

func collect(opts []Option) options {
	o := options{now: time.Now}
	for _, f := range opts {
		f(&o)
	}
	return o
}

type registry map[string]Provider

func (r registry) Provider(name string) (Provider, bool) { p, ok := r[name]; return p, ok }

// Default returns the registry of Google, Apple, Microsoft and GitHub with their
// fixed endpoints.
// client is used for the requests to them, with the limits of this package
// added (see NewClient); nil means NewClient().
func Default(client *http.Client, opts ...Option) Registry {
	e := defaultEndpoints()
	return registry{
		"google":    NewGoogle(e.google, client, opts...),
		"apple":     NewApple(e.apple, client, opts...),
		"microsoft": NewMicrosoft(e.microsoft, client, opts...),
		"github":    NewGitHub(e.github, client, opts...),
	}
}

// fixedEndpoints are the endpoints of the four fixed providers.
type fixedEndpoints struct{ google, apple, microsoft, github Endpoints }
