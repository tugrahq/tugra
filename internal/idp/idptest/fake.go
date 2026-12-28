// Package idptest is a fake OpenID Connect provider for tests: Google, Apple,
// Microsoft and GitHub (OAuth 2.0 with an API, no ID token) in one server. It has an authorization endpoint (answers with a
// redirect, or with the auto-submitted form of Apple's form_post), a token
// endpoint that checks the client secret (Google) or the ES256 client secret
// JWT (Apple), PKCE and the single use of the code, and a JWKS endpoint with
// several keys and rotation. It signs ID tokens, and a switch per defect
// (Defect) breaks one rule at a time.
//
// It is a test helper only. Nothing in a release build uses it.
package idptest

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/tugrahq/tugra/internal/idp"
)

// Credentials that the fake accepts.
const (
	GoogleClientID     = "google-client.apps.example"
	GoogleClientSecret = "google-secret-for-tests"
	AppleClientID      = "com.example.tugra.web"
	AppleTeamID        = "TEAM123456"
	AppleKeyID         = "KEY1234567"

	MicrosoftClientID     = "00000000-1111-2222-3333-444444444444"
	MicrosoftClientSecret = "microsoft-secret-for-tests"
	GitHubClientID        = "github-client-for-tests"
	GitHubClientSecret    = "github-secret-for-tests"
	// MicrosoftDirectory is the id of the directory (tid) of the Microsoft user
	// of the fake until a test sets another.
	MicrosoftDirectory = "7a6b5c4d-3e2f-4a1b-8c9d-0e1f2a3b4c5d"
)

// User is the person who signs in at the fake.
type User struct {
	Subject, Email, Name string
	EmailVerified        bool
	// PrivateEmail sets is_private_email (Apple).
	PrivateEmail bool
	// HostedDomain sets hd (Google).
	HostedDomain string
	// TenantID is the tid claim (Microsoft); MicrosoftDirectory if empty.
	// XmsEdov sets xms_edov: the directory proved that it owns the domain of
	// the address. Microsoft sends no email_verified.
	TenantID string
	XmsEdov  bool
	// Login is the login name (GitHub). Subject is the numeric id there.
	// GitHubEmails replaces the addresses of the account; nil means the one
	// address Email, primary, verified as EmailVerified says.
	Login        string
	GitHubEmails []GitHubEmail
}

// GitHubEmail is an entry of GET /user/emails.
type GitHubEmail struct {
	Email    string `json:"email"`
	Primary  bool   `json:"primary"`
	Verified bool   `json:"verified"`
}

// Fake is the fake provider.
type Fake struct {
	appleKey *ecdsa.PrivateKey

	mu        sync.Mutex
	base      string
	defects   map[Defect]bool
	users     map[string]User
	seen      map[string]bool // provider + subject that has had the first-time name
	codes     map[string]*code
	signing   int   // index of the signing key in the pool
	published []int // indexes of the published keys
	nextKey   int
	maxAge    int
	manual    bool
	redirects []string // registered redirect URIs
	counts    map[string]int
	tokens    map[string]User // access tokens of GitHub
	srv       *httptest.Server
}

// NewFake returns a fake without a server. Give it its address with SetBase and
// serve Handler, for a run outside a Go test (the end-to-end run).
func NewFake() *Fake {
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		panic(err)
	}
	f := &Fake{
		appleKey: k, defects: map[Defect]bool{}, seen: map[string]bool{}, codes: map[string]*code{},
		counts: map[string]int{}, maxAge: 3600,
		users: map[string]User{
			"google":    {Subject: "google-sub-1", Email: "person@example.com", Name: "Pat Person", EmailVerified: true, HostedDomain: "example.com"},
			"apple":     {Subject: "apple-sub-1", Email: "person@example.com", EmailVerified: true},
			"microsoft": {Subject: "microsoft-sub-1", Email: "person@example.com", Name: "Pat Person", XmsEdov: true},
			"github":    {Subject: "4242", Email: "person@example.com", Name: "Pat Person", EmailVerified: true, Login: "patperson"},
		},
		tokens:  map[string]User{},
		signing: 0, published: []int{0, 1}, nextKey: 2,
	}
	return f
}

// New starts a fake with a TLS server that is closed when the test ends.
func New(tb testing.TB) *Fake {
	tb.Helper()
	f := NewFake()
	f.srv = httptest.NewTLSServer(f.Handler())
	f.base = f.srv.URL
	tb.Cleanup(f.srv.Close)
	return f
}

// RegisterRedirect registers a redirect URI, as the owner does at a real
// provider. The authorization endpoint refuses any other.
func (f *Fake) RegisterRedirect(uri string) {
	f.mu.Lock()
	f.redirects = append(f.redirects, uri)
	f.mu.Unlock()
}

// registered returns the registered redirect URI that equals uri (the stored
// copy), or "".
func (f *Fake) registered(uri string) string {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, r := range f.redirects {
		if r == uri {
			return r
		}
	}
	return ""
}

// SetBase sets the address that the fake is served at (no trailing slash).
func (f *Fake) SetBase(base string) {
	f.mu.Lock()
	f.base = strings.TrimRight(base, "/")
	f.mu.Unlock()
}

// URL is the address of the fake.
func (f *Fake) URL() string { f.mu.Lock(); defer f.mu.Unlock(); return f.base }

// Client is an HTTP client that trusts the certificate of the fake.
func (f *Fake) Client() *http.Client {
	if f.srv == nil {
		return http.DefaultClient
	}
	return f.srv.Client()
}

// Endpoints returns the endpoints of "google", "apple", "microsoft" or "github"
// at the fake.
func (f *Fake) Endpoints(provider string) idp.Endpoints { return idp.EndpointsAt(f.URL(), provider) }

// Config returns the client settings that the fake accepts for a provider.
func (f *Fake) Config(provider string) idp.ClientConfig {
	switch provider {
	case "google":
		return idp.ClientConfig{ClientID: GoogleClientID, ClientSecret: []byte(GoogleClientSecret)}
	case "microsoft":
		return idp.ClientConfig{ClientID: MicrosoftClientID, ClientSecret: []byte(MicrosoftClientSecret), MicrosoftTenant: "common"}
	case "github":
		return idp.ClientConfig{ClientID: GitHubClientID, ClientSecret: []byte(GitHubClientSecret)}
	}
	return idp.ClientConfig{ClientID: AppleClientID, TeamID: AppleTeamID, KeyID: AppleKeyID, PrivateKey: f.ApplePrivateKeyPEM()}
}

// ApplePrivateKeyPEM is the test .p8 file (PKCS#8 PEM).
func (f *Fake) ApplePrivateKeyPEM() []byte {
	der, err := x509.MarshalPKCS8PrivateKey(f.appleKey)
	if err != nil {
		panic(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
}

type registry map[string]idp.Provider

func (r registry) Provider(name string) (idp.Provider, bool) { p, ok := r[name]; return p, ok }

// Registry returns the four fixed providers pointed at the fake.
func (f *Fake) Registry(opts ...idp.Option) idp.Registry {
	return registry{
		"google":    idp.NewGoogle(f.Endpoints("google"), f.Client(), opts...),
		"apple":     idp.NewApple(f.Endpoints("apple"), f.Client(), opts...),
		"microsoft": idp.NewMicrosoft(f.Endpoints("microsoft"), f.Client(), opts...),
		"github":    idp.NewGitHub(f.Endpoints("github"), f.Client(), opts...),
	}
}

// SetUser sets who signs in at provider ("google", "apple", "microsoft" or
// "github") from now on. With
// "google/<tenant>" it sets who signs in for that tenant only (the tenant of
// the redirect URI), which wins over the setting for the provider.
func (f *Fake) SetUser(provider string, u User) {
	f.mu.Lock()
	f.users[provider] = u
	f.mu.Unlock()
}

// Set turns defects on.
func (f *Fake) Set(d ...Defect) {
	f.mu.Lock()
	for _, x := range d {
		f.defects[x] = true
	}
	f.mu.Unlock()
}

// Clear turns all defects off.
func (f *Fake) Clear() {
	f.mu.Lock()
	clear(f.defects)
	f.mu.Unlock()
}

func (f *Fake) has(d Defect) bool { f.mu.Lock(); defer f.mu.Unlock(); return f.defects[d] }

// Rotate makes a new key the signing key and publishes it. With retireOld the
// keys that were published before are removed from the JWKS.
func (f *Fake) Rotate(retireOld bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.signing = f.nextKey
	f.nextKey++
	if retireOld {
		f.published = []int{f.signing}
	} else {
		f.published = append(f.published, f.signing)
	}
}

// SetJWKSMaxAge sets the max-age of the Cache-Control header of the JWKS, in seconds.
func (f *Fake) SetJWKSMaxAge(seconds int) {
	f.mu.Lock()
	f.maxAge = seconds
	f.mu.Unlock()
}

// SetManualApproval makes the authorization endpoint show a page with the
// buttons "Approve" and "Deny" (for a browser) and not answer at once.
func (f *Fake) SetManualApproval(on bool) {
	f.mu.Lock()
	f.manual = on
	f.mu.Unlock()
}

// Requests is how many requests an endpoint ("auth", "token", "jwks") has had.
func (f *Fake) Requests(endpoint string) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.counts[endpoint]
}

func (f *Fake) count(endpoint string) {
	f.mu.Lock()
	f.counts[endpoint]++
	f.mu.Unlock()
}

func (f *Fake) now() time.Time { return time.Now() }
