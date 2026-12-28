package signin

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/netip"
	"slices"
	"strconv"
	"time"

	"github.com/tugrahq/tugra/internal/audit"
	"github.com/tugrahq/tugra/internal/directory"
	"github.com/tugrahq/tugra/internal/idp"
	"github.com/tugrahq/tugra/internal/idpstore"
	"github.com/tugrahq/tugra/internal/onetime"
	"github.com/tugrahq/tugra/internal/ratelimit"
	"github.com/tugrahq/tugra/internal/session"
	"github.com/tugrahq/tugra/internal/token"
)

// Paths of the native sign-in with Google and Apple below an issuer.
const (
	// SocialPath takes the ID token that the SDK of a provider gave to an app.
	SocialPath = "/sign-in/social"
	// SocialNoncePath issues the one-time nonce that the app gives to the SDK.
	SocialNoncePath = "/sign-in/social/nonce"
)

const (
	purposeNativeNonce = "social_native_nonce"
	purposeNativeToken = "social_native_token"
	// nonceTTL is how long the app has to go to the provider and back.
	nonceTTL = 5 * time.Minute
	// maxName is the longest display name that is read from a request.
	maxName = 1024
)

// The results that the metric counts, besides the audit reasons that are the
// same words.
const (
	resultSuccess     = "success"
	resultMFARequired = "mfa_required"
)

// SocialOptions are what the native sign-in needs beyond the password flow.
type SocialOptions struct {
	// Providers finds Google and Apple, Store has the settings of the tenant.
	Providers idp.Registry
	Store     *idpstore.Store
	// Observe counts how a request ended. It may be nil.
	Observe func(provider, result string)
}

// WithSocial turns the native sign-in on. Without it SocialSignIn and
// SocialNonce answer 404.
func (e *Endpoint) WithSocial(o SocialOptions) *Endpoint {
	e.social = &o
	return e
}

type socialNonceRequest struct {
	Provider string `json:"provider"`
	IP       string `json:"ip"`
}

type socialNonceResponse struct {
	// Nonce is given to the SDK of the provider as the nonce of the sign-in.
	Nonce     string `json:"nonce"`
	ExpiresIn int    `json:"expires_in"`
}

type socialRequest struct {
	Provider string `json:"provider"`
	IDToken  string `json:"id_token"`
	// Nonce is the value that SocialNonce issued and that the app gave to the SDK.
	Nonce string `json:"nonce"`
	// Name is the display name that Apple gives to the app at the first sign-in
	// only. It is not signed, so it is only the name of a user that is created now.
	Name string `json:"name"`
	IP   string `json:"ip"`
	// UserAgent is the User-Agent header of the end user, optional.
	UserAgent string `json:"user_agent"`
	// Audience is the audience of the access token. Without it, the client's own.
	Audience string `json:"audience"`
}

func (r socialRequest) clientHint() (string, string) { return r.IP, r.UserAgent }

// nonceData is what an issued nonce is bound to, besides the tenant and the
// client (its subject).
type nonceData struct {
	Provider string `json:"provider"`
}

// observe counts the end of a request.
func (e *Endpoint) observe(provider, result string) {
	if e.social != nil && e.social.Observe != nil {
		e.social.Observe(provider, result)
	}
}

// socialOn answers 404 and returns false if the native sign-in is not turned on.
func (e *Endpoint) socialOn(w http.ResponseWriter) bool {
	if e.social == nil {
		fail(w, http.StatusNotFound, "not_found", "")
		return false
	}
	return true
}

// socialAddress reads the optional IP address of the end user. It answers and
// returns false if it is not one.
func socialAddress(w http.ResponseWriter, ip string) (netip.Addr, bool) {
	if ip == "" {
		return netip.Addr{}, true
	}
	address, err := netip.ParseAddr(ip)
	if err != nil {
		fail(w, http.StatusBadRequest, "invalid_request", "ip is not an IP address")
	}
	return address, err == nil
}

// socialLimit counts a request against purpose. It answers and returns false
// if the limit is reached.
func (e *Endpoint) socialLimit(w http.ResponseWriter, r *http.Request, purpose ratelimit.Purpose, tenant string, client directory.Client, address netip.Addr) bool {
	_, err := e.limiter.Allow(r.Context(), purpose, tenant, ratelimit.Subjects{User: client.ID, Source: address})
	var limited *ratelimit.LimitedError
	switch {
	case err == nil:
		return true
	case errors.As(err, &limited):
		w.Header().Set("Retry-After", strconv.Itoa(limited.Seconds()))
		fail(w, http.StatusTooManyRequests, "too_many_attempts", "")
	default:
		e.serverError(w, "cannot count a native sign-in", tenant, err)
	}
	return false
}

// socialProvider finds the provider and the settings of the tenant, if the
// tenant offers it. It answers and returns false otherwise.
func (e *Endpoint) socialProvider(w http.ResponseWriter, r *http.Request, tenant, name string) (idp.Provider, idpstore.Config, bool) {
	prov, known := e.social.Providers.Provider(name)
	if !idpstore.Valid(name) || !known {
		fail(w, http.StatusBadRequest, "invalid_request", "provider is google or apple")
		return nil, idpstore.Config{}, false
	}
	offered, err := e.social.Store.Enabled(r.Context(), tenant)
	if err != nil {
		e.serverError(w, "cannot read the identity providers", tenant, err)
		return nil, idpstore.Config{}, false
	}
	if !slices.Contains(offered, name) {
		e.observe(name, "provider_disabled")
		fail(w, http.StatusConflict, "provider_disabled", "the tenant does not offer this provider")
		return nil, idpstore.Config{}, false
	}
	cfg, err := e.social.Store.Effective(r.Context(), tenant, name)
	if err != nil {
		e.serverError(w, "cannot read the settings of an identity provider", tenant, err)
		return nil, idpstore.Config{}, false
	}
	return prov, cfg, true
}

// SocialNonce issues the nonce of one native sign-in: random, bound to the
// client and the provider, valid for 5 minutes and for one use. The app gives
// it to the SDK of the provider (Apple: its SHA-256 in hex, as the SDK of Apple
// is meant to be used), so the ID token that comes back is for this sign-in.
func (e *Endpoint) SocialNonce(w http.ResponseWriter, r *http.Request, tenant, _ string) {
	client, req, ok := begin[socialNonceRequest](e, w, r, tenant)
	if !ok || !e.socialOn(w) {
		return
	}
	address, ok := socialAddress(w, req.IP)
	if !ok || !e.socialLimit(w, r, ratelimit.SocialNonce, tenant, client, address) {
		return
	}
	if _, _, ok := e.socialProvider(w, r, tenant, req.Provider); !ok {
		return
	}
	data, _ := json.Marshal(nonceData{Provider: req.Provider})
	nonce, err := e.challenges.Issue(r.Context(), onetime.Params{
		Tenant: tenant, Purpose: purposeNativeNonce, Subject: client.ID, TTL: nonceTTL, Data: data,
	})
	if err != nil {
		e.serverError(w, "cannot issue a nonce", tenant, err)
		return
	}
	reply(w, http.StatusOK, socialNonceResponse{Nonce: nonce, ExpiresIn: int(nonceTTL.Seconds())})
}

// nonceFor says whether nonce was issued to this client for
// this provider and is not used up or expired. It does not use it up.
func (e *Endpoint) nonceFor(r *http.Request, tenant string, client directory.Client, provider, nonce string) (bool, error) {
	pending, err := e.challenges.Peek(r.Context(), tenant, purposeNativeNonce, nonce)
	if errors.Is(err, onetime.ErrInvalid) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	var data nonceData
	if json.Unmarshal(pending.Data, &data) != nil {
		return false, nil
	}
	return pending.Subject == client.ID && data.Provider == provider, nil
}

// SocialSignIn signs a user in with the ID token that an app got from the SDK
// of Google or Apple. The call is the backend's: the app sends the token to its
// own server and the server calls this with its client credentials, as for the
// other direct calls. The token is validated like one of the browser flow, and
// the person is found, linked or created by the same rules.
func (e *Endpoint) SocialSignIn(w http.ResponseWriter, r *http.Request, tenant, issuerURL string) {
	client, req, ok := begin[socialRequest](e, w, r, tenant)
	if !ok || !e.socialOn(w) {
		return
	}
	if req.IDToken == "" || req.Nonce == "" || len(req.Name) > maxName {
		fail(w, http.StatusBadRequest, "invalid_request", "id_token and nonce are required; name has at most 1024 bytes")
		return
	}
	// Before anything is checked, so that a refused audience tells nothing.
	audience, err := client.AudienceFor(req.Audience)
	if err != nil {
		fail(w, http.StatusBadRequest, "invalid_request", "the client may not request this audience")
		return
	}
	address, ok := socialAddress(w, req.IP)
	if !ok {
		return
	}
	if !e.socialLimit(w, r, ratelimit.SocialNative, tenant, client, address) {
		e.observe(req.Provider, "rate_limited")
		return
	}
	prov, cfg, ok := e.socialProvider(w, r, tenant, req.Provider)
	if !ok {
		return
	}
	failed := func(status int, code, reason string) {
		e.observe(req.Provider, reason)
		e.record(r, tenant, "user.sign_in", audit.Failure, audit.Actor{Type: audit.Anonymous, Realm: tenant},
			audit.Target{Type: "client", ID: client.ID}, map[string]any{"reason": reason, "via": "social", "idp": req.Provider})
		fail(w, status, code, "")
	}
	valid, err := e.nonceFor(r, tenant, client, req.Provider, req.Nonce)
	if err != nil {
		e.serverError(w, "cannot read a nonce", tenant, err)
		return
	}
	if !valid {
		failed(http.StatusBadRequest, "invalid_nonce", "nonce_invalid")
		return
	}
	claims, err := prov.VerifyIDToken(r.Context(), idp.ClientConfig{
		ClientID: cfg.ClientID, AdditionalClientIDs: cfg.AdditionalClientIDs,
	}, req.IDToken, req.Nonce)
	switch {
	case err == nil:
	case errors.Is(err, idp.ErrInvalidToken):
		failed(http.StatusUnauthorized, "invalid_id_token", "token_invalid")
		return
	case errors.Is(err, idp.ErrUnavailable):
		w.Header().Set("Retry-After", "5")
		failed(http.StatusServiceUnavailable, "provider_unavailable", "provider_unavailable")
		return
	default:
		e.observe(req.Provider, "other")
		e.serverError(w, "cannot validate the ID token of a native sign-in", tenant, err)
		return
	}
	// The token is kept until it would be refused for its age anyway.
	first, err := e.challenges.Seen(r.Context(), tenant, purposeNativeToken, req.IDToken, time.Until(claims.Expires)+time.Minute+time.Second)
	if err != nil {
		e.serverError(w, "cannot remember an ID token", tenant, err)
		return
	}
	if !first {
		failed(http.StatusUnauthorized, "invalid_id_token", "token_replayed")
		return
	}
	// The nonce is used up only now, by the one request that got this far.
	if _, err := e.challenges.Consume(r.Context(), tenant, purposeNativeNonce, req.Nonce); errors.Is(err, onetime.ErrInvalid) {
		failed(http.StatusBadRequest, "invalid_nonce", "nonce_invalid")
		return
	} else if err != nil {
		e.serverError(w, "cannot use a nonce", tenant, err)
		return
	}
	// The name of Apple is not in the token. What the app sends is unsigned: it
	// is only the display name of a user that is created now.
	if req.Provider == idpstore.Apple {
		claims.Name = idp.CleanName(req.Name)
	}
	if !cfg.DomainAllowed(claims.Email, claims.EmailVerified, claims.HostedDomain) {
		failed(http.StatusForbidden, "domain_not_allowed", "domain_not_allowed")
		return
	}
	result, err := directory.ResolveSocialPolicy(r.Context(), e.pool, tenant, directory.SocialClaims{
		Provider: req.Provider, Subject: claims.Subject, Email: claims.Email, Name: claims.Name,
		EmailVerified: claims.EmailVerified, PrivateEmail: claims.PrivateEmail, HostedDomain: claims.HostedDomain,
	}, directory.SocialPolicy{AllowSignUp: cfg.AllowSignUp, DefaultRoles: cfg.DefaultRoles})
	switch {
	case err == nil:
	case errors.Is(err, directory.ErrSocialEmailMissing):
		failed(http.StatusForbidden, "email_missing", "email_missing")
		return
	case errors.Is(err, directory.ErrSocialEmailNotVerified):
		failed(http.StatusForbidden, "email_not_verified", "email_not_verified")
		return
	case errors.Is(err, directory.ErrSocialSignUpDisabled):
		failed(http.StatusForbidden, "sign_up_disabled", "sign_up_disabled")
		return
	case errors.Is(err, directory.ErrSocialAccountExists):
		failed(http.StatusForbidden, "account_exists", "account_exists")
		return
	case errors.Is(err, directory.ErrSocialAccountPrivileged):
		// The backend is not told that the user is an administrator: the audit event is.
		failed(http.StatusForbidden, "account_exists", "account_privileged")
		return
	case errors.Is(err, directory.ErrSocialUserNotUsable):
		// Not told apart from a refusal of the provider: the account state is not for the backend.
		failed(http.StatusForbidden, "access_denied", "user_not_usable")
		return
	default:
		e.observe(req.Provider, "other")
		e.serverError(w, "cannot resolve a native sign-in", tenant, err)
		return
	}
	e.recordResolved(r, tenant, req.Provider, result, claims.PrivateEmail)
	user := result.User
	if e.challenged(w, r, tenant, client, user, req.Audience, req.Provider) {
		e.observe(req.Provider, resultMFARequired)
		return
	}
	tokens, err := e.sessions.StartFederated(r.Context(), tenant, issuerURL, user, client, audience, session.Federated, req.Provider)
	if errors.Is(err, directory.ErrNotFound) { // suspended in the meantime
		failed(http.StatusForbidden, "access_denied", "user_not_usable")
		return
	}
	if err != nil {
		e.serverError(w, "cannot start the session", tenant, err)
		return
	}
	e.record(r, tenant, "user.sign_in", audit.Success, audit.Actor{Type: audit.User, ID: user.Subject(), Realm: tenant},
		audit.Target{Type: "user", ID: user.Subject()}, signInDetails(client, audience, session.Federated, req.Provider))
	e.observe(req.Provider, resultSuccess)
	reply(w, http.StatusOK, signInResponse{
		Status: "authenticated", AccessToken: tokens.Access, RefreshToken: tokens.Refresh,
		TokenType: "Bearer", ExpiresIn: int(token.AccessLifetime.Seconds()),
	})
}

// signInDetails are the details of the audit event of a sign-in that worked.
func signInDetails(client directory.Client, audience string, amr []string, idp string) map[string]any {
	d := map[string]any{"client": client.ID, "audience": audience, "amr": amr}
	if idp != "" {
		d["via"], d["idp"] = "social", idp
	}
	return d
}

// recordResolved audits a new identity and the clean-up of an account, as the
// browser flow does.
func (e *Endpoint) recordResolved(r *http.Request, tenant, provider string, res directory.SocialResult, private bool) {
	if res.Outcome == directory.OutcomeSignedIn {
		return
	}
	subject := directory.UUIDString(res.User.ID)
	actor := audit.Actor{Type: audit.User, ID: subject, Realm: tenant}
	target := audit.Target{Type: "user", ID: subject}
	if res.Outcome == directory.OutcomeCreated {
		e.audit.Record(r.Context(), audit.Event{
			Tenant: tenant, Action: "user.create", Outcome: audit.Success, Actor: actor, Target: target,
			Details: map[string]any{"via": "social", "idp": provider},
		})
	}
	e.audit.Record(r.Context(), audit.Event{
		Tenant: tenant, Action: "identity.link", Outcome: audit.Success, Actor: actor, Target: target,
		Details: map[string]any{
			"idp": provider, "how": res.How, "email_verified_before": res.EmailVerifiedBefore,
			"password_cleared": res.PasswordCleared, "sessions_ended": res.SessionsEnded, "private_email": private,
		},
	})
	if res.SessionsEnded {
		e.audit.Record(r.Context(), audit.Event{
			Tenant: tenant, Action: "session.end", Outcome: audit.Success,
			Actor:   audit.Actor{Type: audit.Anonymous, Realm: tenant},
			Target:  target,
			Details: map[string]any{"via": "social", "idp": provider, "reason": "account_cleaned"},
		})
	}
}
