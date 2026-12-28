package oauth

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"time"

	"github.com/jackc/pgx/v5/pgtype"

	"github.com/tugrahq/tugra/internal/audit"
	"github.com/tugrahq/tugra/internal/directory"
	"github.com/tugrahq/tugra/internal/i18n"
	"github.com/tugrahq/tugra/internal/login"
	"github.com/tugrahq/tugra/internal/onetime"
	"github.com/tugrahq/tugra/internal/page"
	"github.com/tugrahq/tugra/internal/ratelimit"
	"github.com/tugrahq/tugra/internal/sso"
)

// ConsentPath is the consent page below the issuer of a tenant.
const ConsentPath = "/consent"

const (
	consentPurpose = "consent"
	// consentTTL is how long the user has to answer the page.
	consentTTL = 10 * time.Minute
)

// pendingConsent is an authorization request that waits for the answer of the
// user. Only the browser sign-in that it names can answer it.
type pendingConsent struct {
	ClientID   string `json:"client_id"`
	Request    []byte `json:"request"`
	SSOSession string `json:"sso_session"`
}

var consentPage = page.MustParse(`{{define "content"}}<h1>{{t "consent.title"}}</h1>
<p>{{t "consent.intro" "client" .Client}}</p>
<p class="muted">{{t "consent.signed_in" "user" .User}}</p>
<ul>
{{range .Scopes}}<li>{{t .}}</li>
{{end}}</ul>
<p>{{t "consent.always"}}</p>
<form method="post" action="consent">
<input type="hidden" name="request" value="{{.Request}}">
<input type="hidden" name="csrf" value="{{.CSRF}}">
<button type="submit" name="decision" value="allow">{{t "consent.allow"}}</button>
<p></p>
<button type="submit" class="secondary" name="decision" value="deny">{{t "consent.deny"}}</button>
</form>{{end}}`)

// consented reports whether the user granted everything that the request asks
// for.
func (e *AuthorizeEndpoint) consented(ctx context.Context, tenant string, req authRequest, user pgtype.UUID) (bool, error) {
	granted, err := directory.ConsentedScopes(ctx, e.o.Pool, tenant, user, req.ClientID)
	return err == nil && directory.ConsentCovers(granted, req.Scopes), err
}

// askConsent keeps the request and sends the browser to the consent page.
func (e *AuthorizeEndpoint) askConsent(w http.ResponseWriter, r *http.Request, tenant string, req authRequest, session sso.Session) {
	if _, err := e.o.Limiter.Allow(r.Context(), ratelimit.LoginRequest, tenant, ratelimit.Subjects{Source: e.o.ClientIP.Addr(r)}); err != nil {
		var limited *ratelimit.LimitedError
		if !errors.As(err, &limited) {
			e.fail(w, r, tenant, req, "cannot count the sign-in request", err)
			return
		}
		e.refuse(w, r, tenant, req, &authError{Code: "temporarily_unavailable", Description: "too many sign-in requests, try again later"})
		return
	}
	data, err := json.Marshal(pendingConsent{ClientID: req.ClientID, Request: req.stored(), SSOSession: directory.UUIDString(session.ID)})
	var token string
	if err == nil {
		token, err = e.o.Challenges.Issue(r.Context(), onetime.Params{
			Tenant: tenant, Purpose: consentPurpose, Subject: directory.UUIDString(session.UserID), TTL: consentTTL, Data: data,
		})
	}
	if err != nil {
		e.fail(w, r, tenant, req, "cannot store the consent request", err)
		return
	}
	page.Headers(w)
	w.Header().Set("Location", e.issuerPath(tenant)+ConsentPath+"?"+url.Values{"request": {token}}.Encode())
	w.WriteHeader(redirectStatus(r))
}

// issuerPath is the public address of the tenant: the cookie of the sign-in and
// the pages live there, never at a host taken from the request.
func (e *AuthorizeEndpoint) issuerPath(tenant string) string {
	return e.o.PublicURL + "/t/" + tenant
}

// consentRequest reads a pending consent and the browser sign-in that may
// answer it. It answers and returns false for anyone else.
func (e *AuthorizeEndpoint) consentRequest(w http.ResponseWriter, r *http.Request, tenant, token string) (pendingConsent, sso.Session, bool) {
	expired := func() {
		page.Error(w, http.StatusBadRequest, i18n.M("common.cannot_sign_in"), i18n.M("signin.expired"))
	}
	var p pendingConsent
	pending, err := e.o.Challenges.Peek(r.Context(), tenant, consentPurpose, token)
	if errors.Is(err, onetime.ErrInvalid) {
		expired()
		return p, sso.Session{}, false
	}
	if err == nil {
		err = json.Unmarshal(pending.Data, &p)
	}
	if err != nil {
		e.fail(w, r, tenant, authRequest{}, "cannot read a consent request", err)
		return p, sso.Session{}, false
	}
	session, err := e.o.SSO.FromRequest(r.Context(), r, tenant)
	if err != nil && !errors.Is(err, sso.ErrNoSession) {
		e.fail(w, r, tenant, authRequest{}, "cannot read the single sign-on session", err)
		return p, session, false
	}
	if err != nil || directory.UUIDString(session.ID) != p.SSOSession || directory.UUIDString(session.UserID) != pending.Subject {
		expired()
		return p, session, false
	}
	return p, session, true
}

func consentBond(token string, session sso.Session) string {
	return "consent:" + directory.UUIDString(session.ID) + ":" + token
}

// Consent serves GET of the consent page.
func (e *AuthorizeEndpoint) Consent(w http.ResponseWriter, r *http.Request, tenant, _ string) {
	token := r.URL.Query().Get("request")
	p, session, ok := e.consentRequest(w, r, tenant, token)
	if !ok {
		return
	}
	req, ok := e.resume(w, r, tenant, p.ClientID, p.Request)
	if !ok {
		return
	}
	user, err := directory.GetUser(r.Context(), e.o.Pool, tenant, session.UserID)
	if err != nil {
		e.fail(w, r, tenant, req, "cannot read the user", err)
		return
	}
	v := struct {
		Request, CSRF, Client, User string
		Scopes                      []i18n.Msg
	}{Request: token, CSRF: e.csrf.Token(tenant, consentBond(token, session)), Client: req.ClientName, User: user.Email, Scopes: login.ScopeTexts(req.Scopes)}
	if v.Client == "" {
		v.Client = req.ClientID
	}
	if v.User == "" {
		v.User = user.Username
	}
	consentPage.Render(w, http.StatusOK, i18n.M("consent.title"), v)
}

// ConsentSubmit serves POST of the consent page: allow or deny.
func (e *AuthorizeEndpoint) ConsentSubmit(w http.ResponseWriter, r *http.Request, tenant, _ string) {
	title := i18n.M("common.cannot_sign_in")
	if !page.SameOrigin(r, e.o.PublicURL) {
		page.Error(w, http.StatusForbidden, title, i18n.M("common.cross_site"))
		return
	}
	values, ok := requestValues(w, r, title)
	if !ok {
		return
	}
	token := values.Get("request")
	p, session, ok := e.consentRequest(w, r, tenant, token)
	if !ok {
		return
	}
	if !e.csrf.Valid(tenant, consentBond(token, session), values.Get("csrf")) {
		page.Error(w, http.StatusForbidden, title, i18n.M("common.form_expired_app"))
		return
	}
	decision := values.Get("decision")
	if decision != "allow" && decision != "deny" {
		page.Error(w, http.StatusBadRequest, title, i18n.M("common.form_invalid"))
		return
	}
	// One answer for each request, on whatever replica.
	if _, err := e.o.Challenges.Consume(r.Context(), tenant, consentPurpose, token); errors.Is(err, onetime.ErrInvalid) {
		page.Error(w, http.StatusBadRequest, title, i18n.M("signin.expired"))
		return
	} else if err != nil {
		e.fail(w, r, tenant, authRequest{}, "cannot use a consent request", err)
		return
	}
	req, ok := e.resume(w, r, tenant, p.ClientID, p.Request)
	if !ok {
		return
	}
	if decision == "deny" {
		e.recordConsent(r, tenant, "consent.deny", req, session)
		redirect(w, r, req.RedirectURI, url.Values{"error": {"access_denied"}, "error_description": {"the user did not allow the access"}}, req.State)
		return
	}
	if err := directory.GrantConsent(r.Context(), e.o.Pool, tenant, session.UserID, req.ClientID, req.Scopes); err != nil {
		e.fail(w, r, tenant, req, "cannot store the consent", err)
		return
	}
	e.recordConsent(r, tenant, "consent.grant", req, session)
	e.mint(w, r, tenant, req, session)
}

func (e *AuthorizeEndpoint) recordConsent(r *http.Request, tenant, action string, req authRequest, session sso.Session) {
	e.o.Audit.Record(r.Context(), audit.Event{
		Tenant: tenant, Action: action, Outcome: audit.Success,
		Actor:   audit.Actor{Type: audit.User, ID: directory.UUIDString(session.UserID), Realm: tenant},
		Target:  audit.Target{Type: "client", ID: req.ClientID},
		Details: map[string]any{"scopes": req.Scopes},
	})
}
