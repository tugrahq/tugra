package idp

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/url"
	"strings"

	"github.com/tugrahq/tugra/internal/egress"
)

// Fixed properties of each provider. PKCE is one constant per provider so that
// it can be turned off for Apple without a redesign (see decisions.md, risk 4).
const (
	googleScopes = "openid email profile"
	appleScopes  = "name email"
	googlePKCE   = true
	applePKCE    = true
)

// provider is the part that Google and Apple share. What differs is data and
// the way the client authenticates.
type provider struct {
	name, mode, scopes string
	pkce               bool
	extra              url.Values // fixed extra parameters of the authorization request
	reauth             url.Values // replaces extra when the person must sign in again; nil if the provider cannot
	provesAuthTime     bool       // see Provider.ProvesAuthTime
	ep                 Endpoints
	// hashedNonce: the native SDK is given the SHA-256 of the nonce, and the
	// token carries that (Apple). Google's carries the nonce as it is.
	hashedNonce bool
	fetch       *fetcher
	ver         *verifier
	// clientAuth adds the client credentials to the token request.
	clientAuth func(cfg ClientConfig, form url.Values, hdr http.Header) error
}

// freshSignIn are the parameters that ask a provider for a new sign-in.
// max_age=0 means the same as prompt=login and also makes a provider of OpenID
// Connect say when the person signed in (auth_time).
func freshSignIn() url.Values { return url.Values{"prompt": {"login"}, "max_age": {"0"}} }

func newProvider(name, mode, scopes string, pkce bool, extra url.Values, ep Endpoints, c *http.Client, o options) *provider {
	p := &provider{name: name, mode: mode, scopes: scopes, pkce: pkce, extra: extra, ep: ep}
	p.fetch = newFetcher(c, name, ep.hosts(), o.observer)
	cache := newJWKSCache(p.fetchKeys, o.now)
	p.ver = &verifier{keys: cache, issuers: ep.Issuers, now: o.now}
	return p
}

func (p *provider) Name() string         { return p.name }
func (p *provider) ResponseMode() string { return p.mode }
func (p *provider) ProvesAuthTime() bool { return p.provesAuthTime }

func (p *provider) AuthURL(a AuthParams) string {
	q := url.Values{
		"response_type": {"code"},
		"client_id":     {a.ClientID},
		"redirect_uri":  {a.RedirectURI},
		"scope":         {p.scopes},
		"state":         {a.State},
		"nonce":         {a.Nonce},
	}
	if p.pkce && a.CodeChallenge != "" {
		q.Set("code_challenge", a.CodeChallenge)
		q.Set("code_challenge_method", "S256")
	}
	if p.mode == "form_post" {
		q.Set("response_mode", "form_post")
	}
	for k, v := range p.extra {
		q[k] = v
	}
	if a.Reauth {
		for k, v := range p.reauth {
			q[k] = v
		}
	}
	// Spaces as %20, which every provider reads. An endpoint that has a query of
	// its own gets the parameters after it.
	authorization, ok := atTenant(p.ep.Authorization, a.MicrosoftTenant)
	if !ok {
		// Not reachable through the settings, which are checked when they are
		// written. Nobody can sign in at an address that does not exist.
		authorization = strings.ReplaceAll(p.ep.Authorization, "{tenant}", "invalid")
	}
	sep := "?"
	if strings.Contains(authorization, "?") {
		sep = "&"
	}
	return authorization + sep + strings.ReplaceAll(q.Encode(), "+", "%20")
}

func (p *provider) fetchKeys(ctx context.Context) (keySet, error) {
	r, err := p.fetch.get(ctx, "jwks", p.ep.JWKS, maxJWKSBody)
	if err != nil {
		return keySet{}, err
	}
	ks, err := parseJWKS(r.body)
	if err != nil {
		return keySet{}, err
	}
	ks.ttl = ttlFromHeader(r.header)
	return ks, nil
}

func (p *provider) Exchange(ctx context.Context, cfg ClientConfig, code, redirectURI, verifier, nonce string) (Claims, error) {
	if cfg.ClientID == "" {
		return Claims{}, ErrBadClient
	}
	form := url.Values{
		"grant_type":   {"authorization_code"},
		"code":         {code},
		"redirect_uri": {redirectURI},
		"client_id":    {cfg.ClientID},
	}
	if p.pkce && verifier != "" {
		form.Set("code_verifier", verifier)
	}
	hdr := http.Header{}
	if err := p.clientAuth(cfg, form, hdr); err != nil {
		return Claims{}, err
	}
	tokenURL, ok := atTenant(p.ep.Token, cfg.MicrosoftTenant)
	if !ok {
		return Claims{}, ErrBadClient
	}
	req, err := http.NewRequest(http.MethodPost, tokenURL, strings.NewReader(form.Encode()))
	if err != nil {
		return Claims{}, unavailable("bad request")
	}
	for k, v := range hdr {
		req.Header[k] = v
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err := p.fetch.do(ctx, "token", req, maxTokenBody)
	if err != nil {
		return Claims{}, err
	}
	switch resp.status {
	case http.StatusOK:
	case http.StatusBadRequest, http.StatusUnauthorized, http.StatusForbidden:
		var e struct {
			Error string `json:"error"`
		}
		_ = json.Unmarshal(resp.body, &e) // the text of the provider is not kept
		if e.Error == "invalid_client" || e.Error == "unauthorized_client" {
			return Claims{}, ErrBadClient
		}
		return Claims{}, ErrBadGrant
	default:
		return Claims{}, unavailableClass(egress.BadResponse, "token endpoint status %d", resp.status)
	}
	var tr struct {
		IDToken string `json:"id_token"`
	}
	if err := json.Unmarshal(resp.body, &tr); err != nil {
		return Claims{}, unavailableClass(egress.BadResponse, "token answer is not valid")
	}
	// The access token of the provider is not read and is dropped with the body.
	return p.ver.verifyWith(ctx, tr.IDToken, tokenRules{audience: cfg.ClientID, nonce: nonce, microsoftTenant: cfg.MicrosoftTenant})
}

// VerifyIDToken validates the ID token of a native app. See Provider.
func (p *provider) VerifyIDToken(ctx context.Context, cfg ClientConfig, idToken, nonce string) (Claims, error) {
	if cfg.ClientID == "" {
		return Claims{}, ErrBadClient
	}
	rules := tokenRules{audience: cfg.ClientID, extraAudiences: cfg.AdditionalClientIDs, nonce: nonce, microsoftTenant: cfg.MicrosoftTenant}
	if p.hashedNonce && nonce != "" {
		sum := sha256.Sum256([]byte(nonce))
		rules.altNonce = hex.EncodeToString(sum[:])
	}
	return p.ver.verifyWith(ctx, idToken, rules)
}

// NewGoogle returns the Google provider with the given endpoints (use the
// constants of Default in production). client nil means NewClient().
func NewGoogle(ep Endpoints, client *http.Client, opts ...Option) Provider {
	p := newProvider("google", "query", googleScopes, googlePKCE, url.Values{"prompt": {"select_account"}}, ep, client, collect(opts))
	// Google documents none, consent and select_account only: there is no way to
	// make it ask for the password, so a fresh sign-in keeps the account chooser.
	p.clientAuth = func(cfg ClientConfig, form url.Values, _ http.Header) error {
		if len(cfg.ClientSecret) == 0 {
			return ErrBadClient
		}
		form.Set("client_secret", string(cfg.ClientSecret))
		return nil
	}
	return p
}
