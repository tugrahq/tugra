// Package social is the sign-in with Google, Apple, Microsoft, GitHub and generic providers: the start, the callback
// and the last step of the browser flow, below the issuer of a tenant. The
// providers and their ID tokens are the business of package idp, the rules that
// link a person to a user are those of directory.ResolveSocial. This package
// ties them to the browser: a one-time state that the provider sends back, a
// cookie that binds the flow to the browser that started it, and a ticket that
// only that browser can use.
package social

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"log/slog"
	"mime"
	"net/http"
	"net/url"
	"strconv"
	"time"

	"github.com/tugrahq/tugra/internal/i18n"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/tugrahq/tugra/internal/audit"
	"github.com/tugrahq/tugra/internal/clientip"
	"github.com/tugrahq/tugra/internal/egress"
	"github.com/tugrahq/tugra/internal/encrypt"
	"github.com/tugrahq/tugra/internal/idp"
	"github.com/tugrahq/tugra/internal/idpstore"
	"github.com/tugrahq/tugra/internal/login"
	"github.com/tugrahq/tugra/internal/logsafe"
	"github.com/tugrahq/tugra/internal/onetime"
	"github.com/tugrahq/tugra/internal/page"
	"github.com/tugrahq/tugra/internal/ratelimit"
	"github.com/tugrahq/tugra/internal/sso"
)

// The purposes of the one-time tokens of the flow.
const (
	PurposeState  = "social_state"
	PurposeTicket = "social_ticket"
)

// ContinuePath is the last step of the flow below the issuer.
const ContinuePath = login.SocialPath + "/continue"

// The places where a sign-in can start.
const (
	// OriginPage is the button of the built-in sign-in page.
	OriginPage = "page"
	// OriginApp is the idp_hint of an authorization request.
	OriginApp = "app"
	// OriginLink is the account page of a user who links an identity.
	OriginLink = "link"
)

const (
	stateTTL  = 10 * time.Minute
	ticketTTL = 2 * time.Minute
	maxForm   = 16 << 10
)

// The reasons that a sign-in fails, which are also the labels of the metric and
// the reason in the audit event.
const (
	reasonState       = "state_invalid"
	reasonBinding     = "binding_failed"
	reasonDenied      = "provider_denied"
	reasonUnavailable = "provider_unavailable"
	reasonToken       = "token_invalid"
	reasonNoEmail     = "email_missing"
	reasonNotVerified = "email_not_verified"
	reasonNoSignUp    = "sign_up_disabled"
	reasonNotUsable   = "user_not_usable"
	reasonDomain      = "domain_not_allowed"
	reasonExists      = "account_exists"
	reasonPrivileged  = "account_privileged"
	reasonIssuer      = "issuer_changed"
	reasonSignature   = "signature_invalid"
	reasonResponse    = "response_invalid"
	reasonAssertion   = "assertion_invalid"
	reasonReplay      = "assertion_replayed"
	reasonRate        = "rate_limited"
	reasonNotFresh    = "sign_in_not_fresh"
	reasonMFA         = "mfa_failed"
	reasonOther       = "other"
)

// Options are what the flow needs.
type Options struct {
	Pool *pgxpool.Pool
	// Providers finds the fixed providers. OIDC makes the generic providers; it may
	// be nil, and then they are not offered. Store has the settings of the
	// tenant.
	Providers idp.Registry
	OIDC      *idp.OIDC
	Store     *idpstore.Store
	// Logins keeps the requests that wait for a sign-in. Tokens keeps the state
	// and the ticket.
	Logins *login.Store
	Tokens *onetime.Store
	SSO    *sso.Service
	Second *login.SecondFactor
	// Box seals the PKCE verifier and the id of the login request.
	Box      *encrypt.Box
	Audit    *audit.Recorder
	Limiter  *ratelimit.Limiter
	ClientIP *clientip.Resolver
	// Continue is the authorization endpoint: it issues the code after the
	// sign-in. Deny sends an error to the application for a sign-in that it
	// started with idp_hint.
	Continue login.Continuation
	Deny     func(w http.ResponseWriter, r *http.Request, tenant string, req login.Request, code, description string)
	// Observe counts how a sign-in ended: success or a reason. It may be nil.
	Observe func(provider, result string)
	// ObserveNotification counts a server-to-server notification of Apple: the
	// event type (unknown for one that is not known, empty if there was none) and
	// how it ended. It may be nil.
	ObserveNotification func(event, result string)
	Logger              *slog.Logger
}

// Endpoint serves the three steps of every tenant.
type Endpoint struct{ o Options }

// New returns the endpoint and registers it as the source social of the second
// step.
func New(o Options) *Endpoint {
	e := &Endpoint{o: o}
	if o.Second != nil {
		o.Second.Handle(login.SourceSocial, e.passed)
		o.Second.HandleRefusal(login.SourceSocial, e.refused)
	}
	return e
}

// stateData is what the one-time state holds. It holds no secret: the verifier
// and the request are sealed, the cookie is a hash.
type stateData struct {
	Provider string `json:"provider"`
	Origin   string `json:"origin"`
	Nonce    string `json:"nonce"`
	// Sealed holds the request id and the PKCE verifier.
	Sealed []byte `json:"sealed"`
	// Cookie names the binding cookie, Binding is the hash of its value.
	Cookie  string `json:"cookie"`
	Binding []byte `json:"binding"`
	// Link is set for a flow that links an identity to a user who is signed in
	// (see StartLink). Such a flow has no sign-in request.
	Link *linkRef `json:"link,omitempty"`
	// SAML is set when a SAML start made the state, so that it is used at the
	// assertion consumer service and nowhere else.
	SAML bool `json:"saml,omitempty"`
	// NotBefore is set when the request asked for a fresh sign-in: the oldest
	// time, in seconds since 1970, that the provider may say the person signed
	// in at.
	NotBefore int64 `json:"not_before,omitempty"`
}

// secrets is what is sealed in the state.
type secrets struct {
	Request  string `json:"request"`
	Verifier string `json:"verifier,omitempty"`
	// SAMLRequest is the id of the authentication request that a SAML start
	// sent: the response has to answer it.
	SAMLRequest string `json:"saml_request,omitempty"`
}

// ticketData is what the ticket holds, next to the user as its subject.
type ticketData struct {
	Provider string `json:"provider"`
	Origin   string `json:"origin"`
	Sealed   []byte `json:"sealed"`
	Cookie   string `json:"cookie"`
	Binding  []byte `json:"binding"`
	// Proved says that the provider vouched for the address of the user, which
	// is what an enrolment code proves under the policy required.
	Proved bool `json:"proved,omitempty"`
	// Link is set for a flow that links an identity; Claims holds what the
	// provider said, sealed. The subject of the ticket is the user.
	Link   *linkRef `json:"link,omitempty"`
	Claims []byte   `json:"claims,omitempty"`
	// SAML says that the provider is a SAML provider (the label of the metric).
	SAML bool `json:"saml,omitempty"`
	// AuthTime is when the provider says the person signed in, in seconds since
	// 1970, for a request that asked for a fresh sign-in.
	AuthTime int64 `json:"auth_time,omitempty"`
}

// passage is the payload of the second step.
type passage struct {
	Provider string `json:"provider"`
	Origin   string `json:"origin"`
	Sealed   []byte `json:"sealed"`
	SAML     bool   `json:"saml,omitempty"`
}

func (e *Endpoint) seal(tenant, use string, v any) ([]byte, error) {
	b, err := json.Marshal(v)
	if err != nil {
		return nil, err
	}
	return e.o.Box.Seal(b, use+"/"+tenant), nil
}

func (e *Endpoint) open(tenant, use string, sealed []byte, v any) error {
	b, err := e.o.Box.Open(sealed, use+"/"+tenant)
	if err != nil {
		return err
	}
	return json.Unmarshal(b, v)
}

func random(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b) // never fails since Go 1.24
	return base64.RawURLEncoding.EncodeToString(b)
}

func hashOf(s string) []byte {
	sum := sha256.Sum256([]byte(s))
	return sum[:]
}

// redirectURI is where the provider sends the person back. It is built from the
// public URL and never from the request.
func redirectURI(issuerURL, provider string) string {
	return issuerURL + login.SocialPath + "/" + provider + "/callback"
}

// Start serves GET <issuer>/login/social/<provider>?request=<id>&origin=page|app.
func (e *Endpoint) Start(w http.ResponseWriter, r *http.Request, tenant, issuerURL string) {
	provider := r.PathValue("provider")
	if !idpstore.ValidKey(provider) {
		page.Error(w, http.StatusNotFound, i18n.M("common.not_found"), i18n.M("common.no_page"))
		return
	}
	if !e.allow(w, r, tenant, ratelimit.SocialStart) {
		e.count(provider, reasonRate)
		return
	}
	q := r.URL.Query()
	id, origin := q.Get("request"), q.Get("origin")
	if origin != OriginPage && origin != OriginApp {
		unusable(w)
		return
	}
	pending, err := e.o.Logins.Get(r.Context(), tenant, id)
	if errors.Is(err, login.ErrNotFound) {
		unusable(w)
		return
	} else if err != nil {
		e.serverError(w, "cannot read the sign-in request", tenant, err)
		return
	}
	stored, _ := url.ParseQuery(string(pending.Data))
	reauth := stored.Get(login.ReauthParam) == "1"
	var notBefore int64
	if reauth {
		maxAge, _ := strconv.ParseInt(stored.Get(login.ReauthMaxAgeParam), 10, 64) // zero if absent
		notBefore = time.Now().Unix() - maxAge
	}
	cfg, ok := e.lookup(w, r, tenant, provider)
	if !ok {
		return
	}
	if cfg.SAML != nil {
		e.startSAML(w, r, flow{tenant: tenant, issuerURL: issuerURL, provider: provider, origin: origin, request: id, saml: true}, cfg, reauth, notBefore)
		return
	}
	prov, fail := e.build(r, provider, cfg)
	if fail != nil {
		e.end(w, r, flow{tenant: tenant, issuerURL: issuerURL, provider: provider, origin: origin, request: id}, *fail)
		return
	}
	verifier, nonce := random(32), random(16)
	cookie, cookieID := random(32), "social-"+hex.EncodeToString([]byte(random(6)))
	sealed, err := e.seal(tenant, "social_state", secrets{Request: id, Verifier: verifier})
	var data []byte
	if err == nil {
		data, err = json.Marshal(stateData{Provider: provider, Origin: origin, Nonce: nonce, Sealed: sealed, Cookie: cookieID, Binding: hashOf(cookie), NotBefore: notBefore})
	}
	var state string
	if err == nil {
		state, err = e.o.Tokens.Issue(r.Context(), onetime.Params{Tenant: tenant, Purpose: PurposeState, Subject: provider, TTL: stateTTL, Data: data})
	}
	if err != nil {
		e.serverError(w, "cannot store the state of a sign-in", tenant, err)
		return
	}
	challenge := sha256.Sum256([]byte(verifier))
	to := prov.AuthURL(idp.AuthParams{
		ClientID: cfg.ClientID, RedirectURI: redirectURI(issuerURL, provider), State: state, Nonce: nonce,
		CodeChallenge: base64.RawURLEncoding.EncodeToString(challenge[:]), Reauth: reauth, MicrosoftTenant: cfg.MicrosoftTenant,
	})
	http.SetCookie(w, e.o.SSO.Cookies().Binding(tenant, cookieID, cookie, stateTTL))
	page.Headers(w)
	w.Header().Set("Location", to)
	w.WriteHeader(http.StatusSeeOther)
}

// lookup finds the settings of the provider of the tenant, if the tenant offers
// it. It answers with a page and returns false otherwise.
func (e *Endpoint) lookup(w http.ResponseWriter, r *http.Request, tenant, name string) (idpstore.Config, bool) {
	offered, err := e.o.Store.Enabled(r.Context(), tenant)
	if err != nil {
		e.serverError(w, "cannot read the identity providers", tenant, err)
		return idpstore.Config{}, false
	}
	if !contains(offered, name) {
		unusable(w)
		return idpstore.Config{}, false
	}
	cfg, err := e.o.Store.Effective(r.Context(), tenant, name)
	if err != nil {
		e.serverError(w, "cannot read the settings of an identity provider", tenant, err)
		return idpstore.Config{}, false
	}
	if cfg.SAML == nil && !e.canBuild(name) {
		unusable(w)
		return idpstore.Config{}, false
	}
	return cfg, true
}

// canBuild says whether this server has the provider at all.
func (e *Endpoint) canBuild(name string) bool {
	if idpstore.Fixed(name) {
		_, ok := e.o.Providers.Provider(name)
		return ok
	}
	return e.o.OIDC != nil
}

// build makes the provider. Google, Apple, Microsoft and GitHub are fixed. A generic provider
// needs the document of its issuer, which may not be reachable: that is a
// failure of the provider, not of the request.
func (e *Endpoint) build(r *http.Request, name string, cfg idpstore.Config) (idp.Provider, *failure) {
	if idpstore.Fixed(name) {
		prov, ok := e.o.Providers.Provider(name)
		if !ok {
			return nil, &misconfig
		}
		return prov, nil
	}
	if e.o.OIDC == nil {
		return nil, &misconfig
	}
	prov, err := e.o.OIDC.Provider(r.Context(), name, cfg.Issuer, cfg.Scopes)
	if err != nil {
		e.o.Logger.Warn("cannot reach the identity provider", "provider", logsafe.Clean(name), "class", string(egress.ClassOf(err)))
		return nil, &unavailable
	}
	return prov, nil
}

func contains(list []string, s string) bool {
	for _, v := range list {
		if v == s {
			return true
		}
	}
	return false
}

// allow counts the request against the limit of its address. It answers and
// returns false if the limit is reached.
func (e *Endpoint) allow(w http.ResponseWriter, r *http.Request, tenant string, purpose ratelimit.Purpose) bool {
	_, err := e.o.Limiter.Allow(r.Context(), purpose, tenant, ratelimit.Subjects{Source: e.o.ClientIP.Addr(r)})
	var limited *ratelimit.LimitedError
	switch {
	case err == nil:
		return true
	case errors.As(err, &limited):
		w.Header().Set("Retry-After", strconv.Itoa(limited.Seconds()))
		page.Error(w, http.StatusTooManyRequests, i18n.M("common.cannot_sign_in"), i18n.M("common.throttled"))
	default:
		e.serverError(w, "cannot count a sign-in with a provider", tenant, err)
	}
	return false
}

// count reports a result. The label is the type of the provider, so that the
// metric has a fixed set of labels however many generic providers there are.
func (e *Endpoint) count(provider, result string) {
	if e.o.Observe != nil {
		e.o.Observe(idpstore.TypeOf(provider), result)
	}
}

// countFlow counts the end of a flow under the type of its provider.
func (e *Endpoint) countFlow(f flow, result string) {
	if f.saml && e.o.Observe != nil {
		e.o.Observe(idpstore.TypeSAML, result)
		return
	}
	e.count(f.provider, result)
}

func (e *Endpoint) serverError(w http.ResponseWriter, message, tenant string, err error) {
	e.o.Logger.Error(message, "tenant", logsafe.Clean(tenant), "error", err.Error())
	page.Error(w, http.StatusInternalServerError, i18n.M("common.wrong_title"), i18n.M("common.try_moment"))
}

// unusable is the page for a request that cannot start, or a state or ticket
// that is not good. It says nothing about why.
func unusable(w http.ResponseWriter) {
	page.Error(w, http.StatusBadRequest, i18n.M("common.cannot_sign_in"), i18n.M("signin.invalid_flow"))
}

// readForm returns the fields of a small URL-encoded form body.
func readForm(w http.ResponseWriter, r *http.Request) (url.Values, bool) {
	return readFormLimit(w, r, maxForm)
}

// readFormLimit is readForm with the size that the form may have.
func readFormLimit(w http.ResponseWriter, r *http.Request, limit int64) (url.Values, bool) {
	if mt, _, err := mime.ParseMediaType(r.Header.Get("Content-Type")); err != nil || mt != "application/x-www-form-urlencoded" {
		unusable(w)
		return nil, false
	}
	r.Body = http.MaxBytesReader(w, r.Body, limit)
	if err := r.ParseForm(); err != nil {
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			page.Error(w, http.StatusRequestEntityTooLarge, i18n.M("common.cannot_sign_in"), i18n.M("common.request_large"))
		} else {
			unusable(w)
		}
		return nil, false
	}
	// Only the body is a form of the provider, not the query of the URL.
	return r.PostForm, true
}

// sameHash compares two hashes in constant time.
func sameHash(a, b []byte) bool { return subtle.ConstantTimeCompare(a, b) == 1 }
