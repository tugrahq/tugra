package idp

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/tugrahq/tugra/internal/egress"
)

// A generic OpenID Connect provider is a provider that an administrator of a
// tenant named by its issuer URL. Everything about it comes from the discovery
// document at the issuer, which is why every request that this file makes goes
// through package egress: the address is the administrator's, not Tugra's.
// See docs/decisions.md, "Generic OpenID Connect provider".

// Limits of the generic provider.
const (
	maxDiscoveryBody = 256 << 10 // bytes
	maxIssuerCache   = 256       // issuers that are kept
	discoveryDefault = 15 * time.Minute
	discoveryMin     = time.Minute
	discoveryMax     = time.Hour
	// discoveryRetry is how long a failed discovery is not tried again, so that
	// a broken provider costs one request in 10 seconds and not one per sign-in.
	discoveryRetry = 10 * time.Second
	maxExtraScopes = 10
)

// Methods of client authentication at the token endpoint.
const (
	authBasic = "client_secret_basic"
	authPost  = "client_secret_post"
)

// Discovery is what Tugra uses of the discovery document of an issuer.
type Discovery struct {
	Issuer string
	// Authorization, Token and JWKS are the endpoints. Each is an https URL that
	// passed egress.CheckURL (or an http URL to a loopback address, where the
	// policy of the installation allows that).
	Authorization, Token, JWKS string
	// AuthMethod is how the client secret is sent: client_secret_basic or
	// client_secret_post.
	AuthMethod string
}

// OIDCOptions are what the generic providers need from the installation.
type OIDCOptions struct {
	// Policy is the outbound allow-list of the installation (outbound_allowed_hosts).
	Policy *egress.Policy
	// Resolver replaces the system resolver, for tests.
	Resolver egress.Resolver
	// Egress counts the outcome of every request, with the purpose "oidc".
	Egress func(purpose string, class egress.Class)
	// Observer is told how long a request took, as for Google and Apple. The
	// provider is always "oidc", so that the label has a fixed set of values.
	Observer Observer
	// Now replaces the clock, for tests.
	Now func() time.Time
}

// OIDC makes the providers of the generic OpenID Connect type. It keeps the
// discovery documents and the keys of the issuers it has met, by issuer, so
// that tenants that name the same issuer share them: both are public.
type OIDC struct {
	opts  egress.Options
	fetch *fetcher
	now   func() time.Time

	mu      sync.Mutex
	issuers map[string]*oidcIssuer
	order   []string // oldest first
}

// NewOIDC returns the maker of generic providers.
func NewOIDC(o OIDCOptions) *OIDC {
	opts := egress.Options{Purpose: "oidc", Policy: o.Policy, Resolver: o.Resolver, Observe: o.Egress}
	now := o.Now
	if now == nil {
		now = time.Now
	}
	return &OIDC{
		opts: opts, now: now, issuers: map[string]*oidcIssuer{},
		fetch: newEgressFetcher(egress.NewClient(opts), opts, o.Observer),
	}
}

// Provider returns the provider for an issuer, with the endpoints of its
// discovery document. slug is its name, scopes are asked for besides openid,
// email and profile. The discovery document is fetched if it is not cached. The
// error is ErrUnavailable, and egress.ClassOf says what kind.
func (o *OIDC) Provider(ctx context.Context, slug, issuer string, scopes []string) (Provider, error) {
	e := o.issuer(issuer)
	d, err := e.discovery(ctx)
	if err != nil {
		return nil, err
	}
	p := &provider{
		name: slug, mode: "query", scopes: scopeString(scopes), pkce: true,
		ep:    Endpoints{Issuers: []string{issuer}, Authorization: d.Authorization, Token: d.Token, JWKS: d.JWKS},
		fetch: o.fetch,
		ver:   &verifier{keys: e.keys, issuers: []string{issuer}, now: o.now, algs: oidcKeys.algs, microsoft: true},
	}
	p.clientAuth = clientAuthMethod(d.AuthMethod)
	// prompt=login is the standard way to ask the person to sign in again.
	p.reauth = url.Values{"prompt": {"login"}}
	return p, nil
}

// Test fetches the discovery document and the keys of an issuer, ignoring what
// is cached, and reports the first failure. egress.ClassOf names the kind.
func (o *OIDC) Test(ctx context.Context, issuer string) error {
	d, err := o.fetchDiscovery(ctx, issuer)
	if err != nil {
		return err
	}
	_, err = o.fetchKeys(ctx, d.JWKS)
	return err
}

func scopeString(extra []string) string {
	all := []string{"openid", "email", "profile"}
	for _, s := range extra {
		if s != "" && !slices.Contains(all, s) && len(all) < 3+maxExtraScopes {
			all = append(all, s)
		}
	}
	return strings.Join(all, " ")
}

// clientAuthMethod puts the client credentials on the token request.
func clientAuthMethod(method string) func(ClientConfig, url.Values, http.Header) error {
	return func(cfg ClientConfig, form url.Values, hdr http.Header) error {
		if len(cfg.ClientSecret) == 0 {
			return ErrBadClient
		}
		if method == authPost {
			form.Set("client_secret", string(cfg.ClientSecret))
			return nil
		}
		// RFC 6749 2.3.1: both parts are form-encoded before they are joined.
		cred := url.QueryEscape(cfg.ClientID) + ":" + url.QueryEscape(string(cfg.ClientSecret))
		hdr.Set("Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte(cred)))
		return nil
	}
}

// oidcIssuer is what is kept for one issuer.
type oidcIssuer struct {
	issuer string
	o      *OIDC
	keys   *jwksCache

	mu      sync.Mutex
	doc     Discovery
	have    bool
	expires time.Time
	lastErr error
	lastTry time.Time
}

// issuer returns the entry of an issuer. At most maxIssuerCache are kept: the
// oldest leaves when a new one comes.
func (o *OIDC) issuer(issuer string) *oidcIssuer {
	o.mu.Lock()
	defer o.mu.Unlock()
	if e, ok := o.issuers[issuer]; ok {
		return e
	}
	e := &oidcIssuer{issuer: issuer, o: o}
	e.keys = newJWKSCache(e.fetchKeys, o.now)
	if len(o.order) >= maxIssuerCache {
		delete(o.issuers, o.order[0])
		o.order = o.order[1:]
	}
	o.issuers[issuer] = e
	o.order = append(o.order, issuer)
	return e
}

// discovery returns the cached document or fetches it. Callers wait for each
// other: one fetch serves them all.
func (e *oidcIssuer) discovery(ctx context.Context) (Discovery, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	now := e.o.now()
	if e.have && now.Before(e.expires) {
		return e.doc, nil
	}
	if e.lastErr != nil && now.Sub(e.lastTry) < discoveryRetry {
		return Discovery{}, e.lastErr
	}
	d, ttl, err := e.o.fetchDiscoveryTTL(ctx, e.issuer)
	e.lastTry = now
	e.lastErr = err
	if err != nil {
		e.have = false
		return Discovery{}, err
	}
	e.doc, e.have, e.expires = d, true, now.Add(ttl)
	return d, nil
}

func (e *oidcIssuer) fetchKeys(ctx context.Context) (keySet, error) {
	d, err := e.discovery(ctx)
	if err != nil {
		return keySet{}, err
	}
	return e.o.fetchKeys(ctx, d.JWKS)
}

func (o *OIDC) fetchDiscovery(ctx context.Context, issuer string) (Discovery, error) {
	d, _, err := o.fetchDiscoveryTTL(ctx, issuer)
	return d, err
}

func (o *OIDC) fetchDiscoveryTTL(ctx context.Context, issuer string) (Discovery, time.Duration, error) {
	r, err := o.fetch.get(ctx, "discovery", strings.TrimRight(issuer, "/")+"/.well-known/openid-configuration", maxDiscoveryBody)
	if err != nil {
		return Discovery{}, 0, err
	}
	d, err := parseDiscovery(r.body, issuer, o.opts)
	if err != nil {
		return Discovery{}, 0, err
	}
	return d, ttlWith(r.header, keyRules{minTTL: discoveryMin, maxTTL: discoveryMax, defaultTTL: discoveryDefault}), nil
}

func (o *OIDC) fetchKeys(ctx context.Context, jwksURI string) (keySet, error) {
	r, err := o.fetch.get(ctx, "jwks", jwksURI, maxJWKSBody)
	if err != nil {
		return keySet{}, err
	}
	ks, err := parseKeys(r.body, oidcKeys)
	if err != nil {
		return keySet{}, err
	}
	ks.ttl = ttlWith(r.header, oidcKeys)
	return ks, nil
}

// parseDiscovery reads a discovery document. The issuer in it has to equal the
// configured one exactly: no normalization, no prefix match. Every endpoint has
// to pass the rules of package egress, and the way to send the client secret
// has to be one that Tugra can do. The error is ErrUnavailable with the class
// bad_response, or the class of the address that was refused.
func parseDiscovery(doc []byte, issuer string, o egress.Options) (Discovery, error) {
	var raw struct {
		Issuer        string   `json:"issuer"`
		Authorization string   `json:"authorization_endpoint"`
		Token         string   `json:"token_endpoint"`
		JWKS          string   `json:"jwks_uri"`
		AuthMethods   []string `json:"token_endpoint_auth_methods_supported"`
	}
	if err := json.Unmarshal(doc, &raw); err != nil {
		return Discovery{}, unavailableClass(egress.BadResponse, "discovery document is not valid")
	}
	if issuer == "" || raw.Issuer != issuer {
		return Discovery{}, unavailableClass(egress.BadResponse, "the issuer of the document is not the configured one")
	}
	for _, u := range []string{raw.Authorization, raw.Token, raw.JWKS} {
		if u == "" {
			return Discovery{}, unavailableClass(egress.BadResponse, "an endpoint is missing")
		}
		if err := egress.CheckURL(u, o); err != nil {
			return Discovery{}, unavailableClass(egress.ClassOf(err), "an endpoint is not allowed")
		}
	}
	method := authBasic
	if len(raw.AuthMethods) > 0 && !slices.Contains(raw.AuthMethods, authBasic) {
		if !slices.Contains(raw.AuthMethods, authPost) {
			return Discovery{}, unavailableClass(egress.BadResponse, "no usable client authentication method")
		}
		method = authPost
	}
	return Discovery{Issuer: issuer, Authorization: raw.Authorization, Token: raw.Token, JWKS: raw.JWKS, AuthMethod: method}, nil
}
