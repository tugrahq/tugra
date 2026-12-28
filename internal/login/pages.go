package login

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"mime"
	"net/http"
	"net/url"
	"strconv"

	"github.com/tugrahq/tugra/internal/i18n"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/tugrahq/tugra/internal/audit"
	"github.com/tugrahq/tugra/internal/clientip"
	"github.com/tugrahq/tugra/internal/directory"
	"github.com/tugrahq/tugra/internal/logsafe"
	"github.com/tugrahq/tugra/internal/page"
	"github.com/tugrahq/tugra/internal/passkey"
	"github.com/tugrahq/tugra/internal/ratelimit"
	"github.com/tugrahq/tugra/internal/session"
	"github.com/tugrahq/tugra/internal/signin"
	"github.com/tugrahq/tugra/internal/sso"
)

// Path is the path of the page below the issuer of a tenant. The authorization
// endpoint sends the browser to Path?request=<id>.
const Path = "/login"

// SocialPath is the start of the sign-in with a provider below the issuer:
// SocialPath/<provider>?request=<id>&origin=page|app.
const SocialPath = "/login/social"

// SAMLPath is where the assertion consumer service of the SAML providers is,
// below the issuer: SAMLPath/<provider>/acs.
const SAMLPath = "/login/saml"

// SAMLMetadataPath is where the metadata of Tugra as a service provider is,
// below the issuer: SAMLMetadataPath/<provider>/metadata.
const SAMLMetadataPath = "/saml"

// ReauthParam names, in a stored request, that the application asked for a new
// sign-in (prompt=login, or a max_age). The sign-in with a provider passes the
// wish on where the provider can honour it.
const ReauthParam = "reauth"

// ReauthMaxAgeParam names, next to ReauthParam, the max_age in seconds of a
// request that did not also ask for prompt=login: a sign-in at a provider may
// be that old.
const ReauthMaxAgeParam = "reauth_max_age"

const maxForm = 16 << 10

// Completed is what the page hands over after a sign-in.
type Completed struct {
	Tenant string
	// IssuerURL is the issuer of the tenant.
	IssuerURL string
	// Request is the stored request, which is now used up.
	Request Request
	User    directory.User
	// Session is the single sign-on session that the sign-in established. Its
	// cookie is already in the response.
	Session sso.Session
}

// Continuation goes on with the authorization request after a sign-in. It answers
// the request, for example with a redirect to the application.
type Continuation func(w http.ResponseWriter, r *http.Request, c Completed)

// Options are what the pages need.
type Options struct {
	Pool          *pgxpool.Pool
	Store         *Store
	Authenticator *signin.Authenticator
	SSO           *sso.Service
	Audit         *audit.Recorder
	ClientIP      *clientip.Resolver
	// PublicURL is TUGRA_PUBLIC_URL, where forms must come from.
	PublicURL string
	// CSRFKeys sign the tokens of the forms. The first one signs, all of
	// them are accepted.
	CSRFKeys [][]byte
	Logger   *slog.Logger
	// ResetAvailable says whether users of the tenant can reset their password
	// by email, so that the page links to it. It may be nil.
	ResetAvailable func(ctx context.Context, tenant string) bool
	// Providers returns the identity providers that the tenant offers, in the
	// order of the buttons. It may be nil: no buttons.
	Providers func(ctx context.Context, tenant string) []Button
	// Passkeys adds the button "Sign in with a passkey". It may be nil.
	Passkeys *passkey.Store
	// Limiter counts the starts and the answers of passkeys. It may be nil.
	Limiter *ratelimit.Limiter
	// Second is the second step of a sign-in. Pages registers itself as the
	// source of its sign-ins.
	Second *SecondFactor
	// Continue is the authorization endpoint. Without it the pages are not
	// available: there is nothing to continue with.
	Continue Continuation
}

// Pages serves the sign-in page of every tenant.
type Pages struct {
	o    Options
	csrf page.CSRF
}

// NewPages returns the pages.
func NewPages(o Options) *Pages {
	p := &Pages{o: o, csrf: page.NewCSRF(o.CSRFKeys...)}
	if o.Second != nil {
		o.Second.Handle(SourcePassword, p.passed)
		o.Second.Handle(SourcePasskey, p.passedPasskey)
	}
	return p
}

var signInPage = page.MustParse(`{{define "content"}}<h1>{{t "signin.title"}}</h1>
{{if .Error}}<p class="alert" id="error" role="alert">{{t .Error}}</p>
{{end}}<form method="post" action="login">
<input type="hidden" name="request" value="{{.Request}}">
<input type="hidden" name="csrf" value="{{.CSRF}}">
<label for="login">{{t "signin.login_label"}}</label>
<input id="login" name="login" type="text" value="{{.Login}}" autocomplete="username" autocapitalize="none" autocorrect="off" spellcheck="false" required{{if not .Login}} autofocus{{end}}>
<label for="password">{{t "common.password"}}</label>
<input id="password" name="password" type="password" autocomplete="current-password" required{{if .Login}} autofocus{{end}}{{if .Error}} aria-describedby="error"{{end}}>
<button type="submit">{{t "signin.title"}}</button>
</form>{{if .Passkey}}
<form method="post" action="login" class="after-form">
<input type="hidden" name="request" value="{{.Request}}">
<input type="hidden" name="csrf" value="{{.CSRF}}">
<input type="hidden" name="passkey_start" value="1">
<button type="submit" class="secondary">{{t "signin.passkey"}}</button>
</form>{{end}}{{if .Social}}
<p class="muted after-form">{{t "signin.or"}}</p>
<nav aria-label="{{t "signin.other_ways"}}">{{range .Social}}<a class="social" href="{{.Href}}">{{t "signin.continue_with" "provider" .Name}}</a>
{{end}}</nav>{{end}}{{if .Reset}}
<p class="after"><a href="forgot-password">{{t "signin.forgot"}}</a></p>{{end}}{{end}}`)

type form struct {
	Request, CSRF, Login string
	Error                i18n.Msg
	// Reset links to the page that sends a reset link.
	Reset bool
	// Passkey shows the button of the sign-in with a passkey.
	Passkey bool
	// Social are the buttons of the providers.
	Social []socialLink
}

// socialLink is the button of a provider.
type socialLink struct{ Name, Href string }

// Button is an identity provider that the tenant offers. Key is google, apple
// or the slug of a generic provider. Label is the text that the administrator
// chose for a generic provider; it may be empty.
type Button struct{ Key, Label string }

// socialNames are the names of the fixed providers for people.
var socialNames = map[string]string{"google": "Google", "apple": "Apple", "microsoft": "Microsoft", "github": "GitHub"}

// Text is the name of the provider on a button: the label, or the name of
// Google or Apple, or the key.
func (b Button) Text() string {
	if b.Label != "" {
		return b.Label
	}
	if n, ok := socialNames[b.Key]; ok {
		return n
	}
	return b.Key
}

// socialError is the alert of a sign-in with a provider that did not work. It
// names the provider and nothing else, and only one that the tenant offers: the
// query is not trusted.
func (p *Pages) socialError(r *http.Request, tenant string) i18n.Msg {
	provider := r.URL.Query().Get("social_error")
	if provider == "" || p.o.Providers == nil {
		return nil
	}
	for _, b := range p.o.Providers(r.Context(), tenant) {
		if b.Key == provider {
			return i18n.M("signin.social_failed", "provider", b.Text())
		}
	}
	return nil
}

// Show serves GET: the form of a request that waits for a sign-in.
func (p *Pages) Show(w http.ResponseWriter, r *http.Request, tenant, _ string) {
	if !p.available(w) {
		return
	}
	id := r.URL.Query().Get("request")
	req, err := p.o.Store.Get(r.Context(), tenant, id)
	switch {
	case errors.Is(err, ErrNotFound):
		expired(w)
	case err != nil:
		p.serverError(w, "cannot read the sign-in request", tenant, err)
	default:
		p.render(w, r, http.StatusOK, tenant, id, req.LoginHint, p.socialError(r, tenant))
	}
}

// Submit serves POST: the credentials of the user.
func (p *Pages) Submit(w http.ResponseWriter, r *http.Request, tenant, issuerURL string) {
	if !p.available(w) {
		return
	}
	if !page.SameOrigin(r, p.o.PublicURL) {
		page.Error(w, http.StatusForbidden, i18n.M("common.cannot_sign_in"), i18n.M("common.cross_site"))
		return
	}
	values, ok := readForm(w, r)
	if !ok {
		return
	}
	id := values.Get("request")
	if !p.csrf.Valid(tenant, id, values.Get("csrf")) {
		page.Error(w, http.StatusForbidden, i18n.M("common.cannot_sign_in"), i18n.M("common.form_expired_app"))
		return
	}
	req, err := p.o.Store.Get(r.Context(), tenant, id)
	if errors.Is(err, ErrNotFound) {
		expired(w)
		return
	}
	if err != nil {
		p.serverError(w, "cannot read the sign-in request", tenant, err)
		return
	}
	switch {
	case p.o.Passkeys != nil && values.Has("passkey_start"):
		p.startPasskey(w, r, tenant, id)
		return
	case p.o.Passkeys != nil && values.Has("passkey_finish"):
		p.finishPasskey(w, r, tenant, issuerURL, id, req, values.Get("ceremony"), values.Get("response"))
		return
	}
	user, secret := values.Get("login"), values.Get("password")
	if !signin.ValidLogin(user) || !signin.ValidPassword(secret) {
		p.render(w, r, http.StatusBadRequest, tenant, id, user, wrongMessage)
		return
	}
	account, err := p.o.Authenticator.Authenticate(r.Context(), tenant, user, secret, p.o.ClientIP.Addr(r))
	var limited *ratelimit.LimitedError
	switch {
	case errors.As(err, &limited):
		w.Header().Set("Retry-After", strconv.Itoa(limited.Seconds()))
		// The start of a lockout is in the log, and not each refusal after it.
		if limited.Started {
			p.failed(r, tenant, req, "rate_limited")
		}
		p.render(w, r, http.StatusTooManyRequests, tenant, id, user, i18n.M("common.throttled"))
		return
	case errors.Is(err, signin.ErrBadCredentials):
		p.failed(r, tenant, req, "invalid_credentials")
		p.render(w, r, http.StatusUnauthorized, tenant, id, user, wrongMessage)
		return
	case err != nil:
		p.serverError(w, "cannot check the credentials", tenant, err)
		return
	}
	step, err := p.o.Second.Needs(r.Context(), tenant, account.ID)
	if err != nil {
		p.serverError(w, "cannot read the second factor", tenant, err)
		return
	}
	if step != StepNone {
		// No session and no cookie yet: the sign-in is not complete.
		ref, _ := parse(id) // the request was read, so the id is one
		p.o.Second.Begin(w, r, tenant, issuerURL, account, step, SourcePassword, req.ClientID, ref)
		return
	}
	p.finish(w, r, tenant, issuerURL, id, req, user, account)
}

// passed goes on with a sign-in whose second factor worked.
func (p *Pages) passed(w http.ResponseWriter, r *http.Request, pass Passed) {
	account, err := directory.GetUser(r.Context(), p.o.Pool, pass.Tenant, pass.User)
	if errors.Is(err, directory.ErrNotFound) {
		expired(w)
		return
	}
	if err != nil {
		p.serverError(w, "cannot read the user", pass.Tenant, err)
		return
	}
	account.SessionEpoch = pass.Epoch // as the first factor read the user
	req, err := p.o.Store.getRef(r.Context(), pass.Tenant, pass.Payload)
	if errors.Is(err, ErrNotFound) {
		expired(w)
		return
	}
	if err != nil {
		p.serverError(w, "cannot read the sign-in request", pass.Tenant, err)
		return
	}
	p.complete(w, r, pass.Tenant, pass.IssuerURL, pass.Payload, req, account, pass.AMR(session.PasswordAndTOTP), expired)
}

var wrongMessage = i18n.M("signin.wrong")

// finish signs the user in and goes on with the request.
func (p *Pages) finish(w http.ResponseWriter, r *http.Request, tenant, issuerURL, id string, req Request, typed string, account directory.User) {
	ref, _ := parse(id) // the request was read, so the id is one
	p.complete(w, r, tenant, issuerURL, ref, req, account, session.Password, func(w http.ResponseWriter) {
		p.failed(r, tenant, req, "invalid_credentials")
		p.render(w, r, http.StatusUnauthorized, tenant, id, typed, wrongMessage)
	})
}

// complete starts the single sign-on session of a user who has proved all that
// is needed and goes on with the request. suspended answers if the user cannot
// sign in any more.
func (p *Pages) complete(w http.ResponseWriter, r *http.Request, tenant, issuerURL string, ref []byte, req Request, account directory.User, amr []string, suspended func(http.ResponseWriter)) {
	ctx := r.Context()
	// The session that the browser had is replaced, not kept beside the new one.
	before, err := p.o.SSO.FromRequest(ctx, r, tenant)
	if err != nil && !errors.Is(err, sso.ErrNoSession) {
		p.o.Logger.Error("cannot read the single sign-on session", "tenant", logsafe.Clean(tenant), "error", err.Error())
	}
	established, err := p.o.SSO.EstablishFor(ctx, w, tenant, account.ID, sso.SignIn{AMR: amr, Epoch: account.SessionEpoch})
	if errors.Is(err, directory.ErrNotFound) { // suspended in the meantime
		suspended(w)
		return
	}
	if err != nil {
		p.serverError(w, "cannot start the single sign-on session", tenant, err)
		return
	}
	p.o.Audit.Record(ctx, audit.Event{
		Tenant: tenant, Action: "user.sign_in", Outcome: audit.Success,
		Actor:   audit.Actor{Type: audit.User, ID: account.Subject(), Realm: tenant},
		Target:  audit.Target{Type: "user", ID: account.Subject()},
		Details: map[string]any{"client": req.ClientID, "via": "browser", "amr": amr},
	})
	if before.ID.Valid {
		if err := p.o.SSO.Replace(ctx, tenant, before.ID, established.ID); err != nil {
			p.o.Logger.Error("cannot end the earlier single sign-on session", "tenant", logsafe.Clean(tenant), "error", err.Error())
		}
	}
	taken, err := p.o.Store.takeRef(ctx, tenant, ref)
	if errors.Is(err, ErrNotFound) { // used by a form sent twice
		expired(w)
		return
	}
	if err != nil {
		p.serverError(w, "cannot take the sign-in request", tenant, err)
		return
	}
	p.o.Continue(w, r, Completed{Tenant: tenant, IssuerURL: issuerURL, Request: taken, User: account, Session: established})
}

// failed audits a sign-in that did not work. The login that was typed is not
// stored, as it may be a password in the wrong field. The same reason is given
// for an account that exists and one that does not.
func (p *Pages) failed(r *http.Request, tenant string, req Request, reason string) {
	p.o.Audit.RecordAnonymousFailure(r.Context(), p.o.ClientIP.Addr(r), audit.Event{
		Tenant: tenant, Action: "user.sign_in", Outcome: audit.Failure,
		Actor:   audit.Actor{Type: audit.Anonymous, Realm: tenant},
		Target:  audit.Target{Type: "client", ID: req.ClientID},
		Details: map[string]any{"reason": reason, "via": "browser"},
	})
}

func (p *Pages) render(w http.ResponseWriter, r *http.Request, status int, tenant, id, login string, message i18n.Msg) {
	reset := p.o.ResetAvailable != nil && p.o.ResetAvailable(r.Context(), tenant)
	var social []socialLink
	if p.o.Providers != nil {
		for _, b := range p.o.Providers(r.Context(), tenant) {
			social = append(social, socialLink{Name: b.Text(), Href: "login/social/" + b.Key + "?" + url.Values{"request": {id}, "origin": {"page"}}.Encode()})
		}
	}
	signInPage.Render(w, status, i18n.M("signin.title"), form{Request: id, CSRF: p.csrf.Token(tenant, id), Login: login, Error: message, Reset: reset, Social: social, Passkey: p.o.Passkeys != nil})
}

// available answers and returns false if the pages cannot finish a sign-in, so
// that nobody types a password into a page that goes nowhere.
func (p *Pages) available(w http.ResponseWriter) bool {
	if p.o.Continue == nil {
		page.Error(w, http.StatusNotFound, i18n.M("common.not_available"), i18n.M("signin.page_unavailable"))
		return false
	}
	return true
}

func (p *Pages) serverError(w http.ResponseWriter, message, tenant string, err error) {
	p.o.Logger.Error(message, "tenant", logsafe.Clean(tenant), "error", err.Error())
	page.Error(w, http.StatusInternalServerError, i18n.M("common.wrong_title"), i18n.M("common.try_moment"))
}

func expired(w http.ResponseWriter) {
	page.Error(w, http.StatusBadRequest, i18n.M("common.cannot_sign_in"), i18n.M("signin.expired"))
}

// readForm answers and returns false unless the body is a small URL-encoded
// form. Only the body is read: the query string of a POST is not a form field.
func readForm(w http.ResponseWriter, r *http.Request) (url.Values, bool) {
	if mediaType, _, err := mime.ParseMediaType(r.Header.Get("Content-Type")); err != nil || mediaType != "application/x-www-form-urlencoded" {
		page.Error(w, http.StatusBadRequest, i18n.M("common.cannot_sign_in"), i18n.M("common.form_invalid"))
		return nil, false
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxForm))
	if err != nil {
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			page.Error(w, http.StatusRequestEntityTooLarge, i18n.M("common.cannot_sign_in"), i18n.M("common.form_large"))
		} else {
			page.Error(w, http.StatusBadRequest, i18n.M("common.cannot_sign_in"), i18n.M("common.form_invalid"))
		}
		return nil, false
	}
	values, err := url.ParseQuery(string(body))
	if err != nil {
		page.Error(w, http.StatusBadRequest, i18n.M("common.cannot_sign_in"), i18n.M("common.form_invalid"))
		return nil, false
	}
	return values, true
}
