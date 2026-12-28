package social

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"time"

	"github.com/tugrahq/tugra/internal/i18n"

	"github.com/tugrahq/tugra/internal/audit"
	"github.com/tugrahq/tugra/internal/directory"
	"github.com/tugrahq/tugra/internal/idp"
	"github.com/tugrahq/tugra/internal/idpstore"
	"github.com/tugrahq/tugra/internal/login"
	"github.com/tugrahq/tugra/internal/logsafe"
	"github.com/tugrahq/tugra/internal/onetime"
	"github.com/tugrahq/tugra/internal/page"
	"github.com/tugrahq/tugra/internal/ratelimit"
)

// failure is the end of a flow that did not work. Reason is the label of the
// metric, Code the error that goes to the application.
type failure struct {
	Reason, Code string
}

// The failures, with the error that the application gets for each.
var (
	denied       = failure{reasonDenied, "access_denied"}
	exists       = failure{reasonExists, "access_denied"}
	privileged   = failure{reasonPrivileged, "access_denied"}
	notFresh     = failure{reasonNotFresh, "access_denied"}
	issuerMoved  = failure{reasonIssuer, "access_denied"}
	unavailable  = failure{reasonUnavailable, "temporarily_unavailable"}
	misconfig    = failure{reasonUnavailable, "server_error"}
	badToken     = failure{reasonToken, "access_denied"}
	noEmail      = failure{reasonNoEmail, "access_denied"}
	notVerified  = failure{reasonNotVerified, "access_denied"}
	noSignUp     = failure{reasonNoSignUp, "access_denied"}
	notUsable    = failure{reasonNotUsable, "access_denied"}
	wrongDomain  = failure{reasonDomain, "access_denied"}
	internalFail = failure{reasonOther, "server_error"}
)

// descriptions are the fixed sentences that go to the application.
var descriptions = map[string]string{
	"access_denied":           "the sign-in with the identity provider was not completed",
	"temporarily_unavailable": "the identity provider is not available, try again later",
	"server_error":            "the server could not complete the sign-in",
}

// flow is what a step knows about the sign-in that it is in.
type flow struct {
	tenant, issuerURL, provider, origin, request string
	// cookie names the binding cookie of the flow, if it is known.
	cookie string
	// link is set for a flow that links an identity to a signed-in user.
	link *linkRef
	// saml says that the provider is a SAML provider: it is the label of the metric.
	saml bool
}

// Callback serves the answer of the provider: GET for Google, a POST of a form
// for Apple. It trusts nothing before the state is used up, and it signs nobody
// in: it hands the browser a ticket that the next step checks against the
// cookie.
func (e *Endpoint) Callback(w http.ResponseWriter, r *http.Request, tenant, issuerURL string) {
	name := r.PathValue("provider")
	if !idpstore.ValidKey(name) || !e.canBuild(name) {
		page.Error(w, http.StatusNotFound, i18n.M("common.not_found"), i18n.M("common.no_page"))
		return
	}
	want := http.MethodGet
	if idpstore.Fixed(name) {
		if prov, _ := e.o.Providers.Provider(name); prov.ResponseMode() == "form_post" {
			want = http.MethodPost
		}
	}
	var ok bool
	if r.Method != want {
		w.Header().Set("Allow", want)
		page.Error(w, http.StatusMethodNotAllowed, i18n.M("common.cannot_sign_in"), i18n.M("common.bad_method"))
		return
	}
	if !e.allow(w, r, tenant, ratelimit.SocialCallback) {
		e.count(name, reasonRate)
		return
	}
	values := r.URL.Query()
	if want == http.MethodPost {
		if values, ok = readForm(w, r); !ok {
			return
		}
	}
	state, ok := single(values, "state")
	if !ok || state == "" {
		e.count(name, reasonState)
		e.audit(r, flow{tenant: tenant, provider: name}, "", reasonState)
		unusable(w)
		return
	}
	used, err := e.o.Tokens.Consume(r.Context(), tenant, PurposeState, state)
	var data stateData
	var inside secrets
	if err == nil {
		err = json.Unmarshal(used.Data, &data)
	}
	if err == nil {
		err = e.open(tenant, "social_state", data.Sealed, &inside)
	}
	if errors.Is(err, onetime.ErrInvalid) || (err == nil && data.Provider != name) {
		e.count(name, reasonState)
		e.audit(r, flow{tenant: tenant, provider: name}, "", reasonState)
		unusable(w)
		return
	}
	if err != nil {
		e.serverError(w, "cannot read the state of a sign-in", tenant, err)
		return
	}
	if data.SAML {
		// A state that a SAML start made does not belong at the callback of OpenID Connect.
		e.count(name, reasonState)
		e.audit(r, flow{tenant: tenant, provider: name}, "", reasonState)
		unusable(w)
		return
	}
	f := flow{tenant: tenant, issuerURL: issuerURL, provider: name, origin: data.Origin, request: inside.Request, cookie: data.Cookie, link: data.Link}
	if cause := values.Get("error"); cause != "" || len(values["error"]) > 0 {
		if cause == "temporarily_unavailable" || cause == "server_error" {
			e.end(w, r, f, unavailable)
		} else {
			e.end(w, r, f, denied)
		}
		return
	}
	code, ok := single(values, "code")
	if !ok || code == "" {
		e.end(w, r, f, denied)
		return
	}
	cfg, fail := e.settings(r, f)
	if fail != nil {
		e.end(w, r, f, *fail)
		return
	}
	if cfg.SAML != nil {
		e.end(w, r, f, denied)
		return
	}
	prov, fail := e.build(r, name, cfg)
	if fail != nil {
		e.end(w, r, f, *fail)
		return
	}
	claims, fail := e.exchange(r, f, prov, cfg, code, inside.Verifier, data.Nonce)
	if fail != nil {
		e.end(w, r, f, *fail)
		return
	}
	if data.Link != nil {
		e.linkTicket(w, r, f, data, claims, cfg.Issuer)
		return
	}
	// The name that Apple posts is not signed. It is only the display name of a
	// user that is created now, never an address and never a reason to link.
	if name == idpstore.Apple {
		claims.Name = idp.ParseAppleUser(values.Get("user"))
	}
	e.conclude(w, r, f, cfg, data, inside, claims, prov.ProvesAuthTime())
}

// conclude ends the first step of a flow that the provider answered with
// claims it vouches for: it applies the rules of the provider and the tenant,
// finds or creates the user, and hands the browser a ticket for the second
// step. Nobody is signed in and no cookie is set: the second step brings the
// binding cookie, which a cross-site POST cannot.
// proves says that the provider can be held to say when the person signed in.
func (e *Endpoint) conclude(w http.ResponseWriter, r *http.Request, f flow, cfg idpstore.Config, data stateData, inside secrets, claims idp.Claims, proves bool) {
	tenant, name := f.tenant, f.provider
	// The request asked for a fresh sign-in. The browser carried the parameters
	// that ask the provider for it, so the answer has to show that it happened.
	var authTime int64
	if data.NotBefore != 0 && proves {
		if !freshSignIn(claims.AuthTime, time.Unix(data.NotBefore, 0), time.Now()) {
			e.o.Logger.Warn("the identity provider did not show a fresh sign-in (auth_time or AuthnInstant missing or too old)", "tenant", logsafe.Clean(tenant), "provider", logsafe.Clean(name))
			e.end(w, r, f, notFresh)
			return
		}
		authTime = claims.AuthTime.Unix()
	}
	// A generic provider may be set to vouch for the addresses of its domains.
	claims.EmailVerified = cfg.Verified(claims.Email, claims.EmailVerified)
	if !cfg.DomainAllowed(claims.Email, claims.EmailVerified, claims.HostedDomain) {
		e.end(w, r, f, wrongDomain)
		return
	}
	result, err := directory.ResolveSocialPolicy(r.Context(), e.o.Pool, tenant, directory.SocialClaims{
		Provider: name, Subject: claims.Subject, Email: claims.Email, Name: claims.Name,
		EmailVerified: claims.EmailVerified, PrivateEmail: claims.PrivateEmail, Issuer: cfg.Issuer, HostedDomain: claims.HostedDomain,
	}, directory.SocialPolicy{AllowSignUp: cfg.AllowSignUp, DefaultRoles: cfg.DefaultRoles, LinkByEmail: cfg.LinkByEmail})
	if err != nil {
		e.end(w, r, f, resolveFailure(err))
		return
	}
	e.recordResolved(r, f, result, claims.PrivateEmail)
	sealed, err := e.seal(tenant, "social_ticket", secrets{Request: inside.Request})
	var ticket string
	if err == nil {
		var td []byte
		td, err = json.Marshal(ticketData{
			Provider: name, Origin: data.Origin, Sealed: sealed, Cookie: data.Cookie, Binding: data.Binding,
			SAML: f.saml, AuthTime: authTime, Proved: claims.EmailVerified && claims.Email != "" && claims.Email == result.User.Email,
		})
		if err == nil {
			ticket, err = e.o.Tokens.Issue(r.Context(), onetime.Params{
				Tenant: tenant, Purpose: PurposeTicket, Subject: directory.UUIDString(result.User.ID), TTL: ticketTTL, Data: td,
			})
		}
	}
	if err != nil {
		e.o.Logger.Error("cannot issue the ticket of a sign-in", "tenant", logsafe.Clean(tenant), "error", err.Error())
		e.end(w, r, f, internalFail)
		return
	}
	page.Headers(w)
	w.Header().Set("Location", f.issuerURL+ContinuePath+"?"+url.Values{"ticket": {ticket}}.Encode())
	w.WriteHeader(http.StatusSeeOther)
}

// settings reads the settings of the provider of the tenant. A provider that
// was removed or turned off while the person was at the provider is a refusal.
func (e *Endpoint) settings(r *http.Request, f flow) (idpstore.Config, *failure) {
	offered, err := e.o.Store.Enabled(r.Context(), f.tenant)
	if err != nil {
		e.o.Logger.Error("cannot read the identity providers", "tenant", logsafe.Clean(f.tenant), "error", err.Error())
		return idpstore.Config{}, &internalFail
	}
	if !contains(offered, f.provider) {
		return idpstore.Config{}, &denied
	}
	cfg, err := e.o.Store.Effective(r.Context(), f.tenant, f.provider)
	if err != nil {
		e.o.Logger.Error("cannot read the settings of an identity provider", "tenant", logsafe.Clean(f.tenant), "provider", f.provider, "error", err.Error())
		return idpstore.Config{}, &misconfig
	}
	return cfg, nil
}

// exchange trades the code for the claims of the ID token and maps the errors
// of the provider layer to failures. Nothing the provider said is kept.
func (e *Endpoint) exchange(r *http.Request, f flow, prov idp.Provider, cfg idpstore.Config, code, verifier, nonce string) (idp.Claims, *failure) {
	claims, err := prov.Exchange(r.Context(), idp.ClientConfig{
		ClientID: cfg.ClientID, ClientSecret: cfg.ClientSecret, TeamID: cfg.TeamID, KeyID: cfg.KeyID, PrivateKey: cfg.PrivateKey,
		MicrosoftTenant: cfg.MicrosoftTenant,
	}, code, redirectURI(f.issuerURL, f.provider), verifier, nonce)
	switch {
	case err == nil:
		return claims, nil
	case errors.Is(err, idp.ErrBadClient), errors.Is(err, idp.ErrInvalidKey):
		// The settings of the tenant are wrong: that is for its administrator.
		e.o.Logger.Error("the identity provider refused the settings of the tenant", "tenant", logsafe.Clean(f.tenant), "provider", f.provider, "error", err.Error())
		return idp.Claims{}, &misconfig
	case errors.Is(err, idp.ErrBadGrant):
		return idp.Claims{}, &denied
	case errors.Is(err, idp.ErrInvalidToken):
		return idp.Claims{}, &badToken
	case errors.Is(err, idp.ErrUnavailable):
		return idp.Claims{}, &unavailable
	}
	e.o.Logger.Error("cannot exchange the code of a provider", "tenant", logsafe.Clean(f.tenant), "provider", f.provider, "error", err.Error())
	return idp.Claims{}, &internalFail
}

// freshSkew is how far the clock of a provider may be off.
const freshSkew = time.Minute

// freshSignIn says whether a sign-in at authTime, as the provider tells it, is
// new enough and not in the future. A provider that told nothing shows nothing.
func freshSignIn(authTime, notBefore, now time.Time) bool {
	return !authTime.IsZero() && !authTime.Before(notBefore.Add(-freshSkew)) && !authTime.After(now.Add(freshSkew))
}

// resolveFailure maps the refusals of the linking rules.
func resolveFailure(err error) failure {
	switch {
	case errors.Is(err, directory.ErrSocialEmailMissing):
		return noEmail
	case errors.Is(err, directory.ErrSocialEmailNotVerified):
		return notVerified
	case errors.Is(err, directory.ErrSocialSignUpDisabled):
		return noSignUp
	case errors.Is(err, directory.ErrSocialUserNotUsable):
		return notUsable
	case errors.Is(err, directory.ErrSocialAccountExists):
		return exists
	case errors.Is(err, directory.ErrSocialAccountPrivileged):
		return privileged
	case errors.Is(err, directory.ErrSocialIssuerChanged):
		return issuerMoved
	}
	return internalFail
}

// recordResolved audits a new identity and the clean-up of an account.
func (e *Endpoint) recordResolved(r *http.Request, f flow, res directory.SocialResult, private bool) {
	if res.Outcome == directory.OutcomeSignedIn {
		return
	}
	subject := directory.UUIDString(res.User.ID)
	actor := audit.Actor{Type: audit.User, ID: subject, Realm: f.tenant}
	target := audit.Target{Type: "user", ID: subject}
	if res.Outcome == directory.OutcomeCreated {
		e.o.Audit.Record(r.Context(), audit.Event{
			Tenant: f.tenant, Action: "user.create", Outcome: audit.Success, Actor: actor, Target: target,
			Details: map[string]any{"via": "social", "idp": f.provider},
		})
	}
	e.o.Audit.Record(r.Context(), audit.Event{
		Tenant: f.tenant, Action: "identity.link", Outcome: audit.Success, Actor: actor, Target: target,
		Details: map[string]any{
			"idp": f.provider, "how": res.How, "email_verified_before": res.EmailVerifiedBefore,
			"password_cleared": res.PasswordCleared, "sessions_ended": res.SessionsEnded, "private_email": private,
		},
	})
	if res.SessionsEnded {
		// The sessions of the account were ended by somebody else than the
		// user, which the existing notice tells the user about.
		e.o.Audit.Record(r.Context(), audit.Event{
			Tenant: f.tenant, Action: "session.end", Outcome: audit.Success,
			Actor:   audit.Actor{Type: audit.Anonymous, Realm: f.tenant},
			Target:  target,
			Details: map[string]any{"via": "social", "idp": f.provider, "reason": "account_cleaned"},
		})
	}
}

// end finishes a flow that did not work. It goes back to where the person came
// from, with a fixed text: the sign-in page of the same request, or the
// redirect URI of the application.
func (e *Endpoint) end(w http.ResponseWriter, r *http.Request, f flow, fail failure) {
	if f.link != nil {
		e.endLink(w, r, f, fail.Reason, linkFailed)
		return
	}
	e.countFlow(f, fail.Reason)
	// The flow is over: its cookie is of no use any more.
	if f.cookie != "" {
		http.SetCookie(w, e.o.SSO.Cookies().Binding(f.tenant, f.cookie, "", 0))
	}
	req, err := e.o.Logins.Get(r.Context(), f.tenant, f.request)
	e.audit(r, f, req.ClientID, fail.Reason)
	if errors.Is(err, login.ErrNotFound) {
		unusable(w)
		return
	}
	if err != nil {
		e.serverError(w, "cannot read the sign-in request", f.tenant, err)
		return
	}
	if f.origin == OriginPage {
		page.Headers(w)
		w.Header().Set("Location", f.issuerURL+login.Path+"?"+url.Values{"request": {f.request}, "social_error": {f.provider}}.Encode())
		w.WriteHeader(http.StatusSeeOther)
		return
	}
	e.o.Deny(w, r, f.tenant, req, fail.Code, descriptions[fail.Code])
}

// audit records a sign-in that failed. The caller is not known, and the person
// is not named: only the provider and the reason.
func (e *Endpoint) audit(r *http.Request, f flow, client, reason string) {
	target := audit.Target{}
	if client != "" {
		target = audit.Target{Type: "client", ID: client}
	}
	e.o.Audit.RecordAnonymousFailure(r.Context(), e.o.ClientIP.Addr(r), audit.Event{
		Tenant: f.tenant, Action: "user.sign_in", Outcome: audit.Failure,
		Actor:   audit.Actor{Type: audit.Anonymous, Realm: f.tenant},
		Target:  target,
		Details: map[string]any{"via": "social", "idp": f.provider, "reason": reason},
	})
}

// single returns the only value of name. It is not ok if it is repeated.
func single(values url.Values, name string) (string, bool) {
	v := values[name]
	if len(v) > 1 {
		return "", false
	}
	return values.Get(name), true
}
