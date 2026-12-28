package oauth

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"mime"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/tugrahq/tugra/internal/i18n"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/tugrahq/tugra/internal/audit"
	"github.com/tugrahq/tugra/internal/clientip"
	"github.com/tugrahq/tugra/internal/directory"
	"github.com/tugrahq/tugra/internal/keys"
	"github.com/tugrahq/tugra/internal/login"
	"github.com/tugrahq/tugra/internal/logsafe"
	"github.com/tugrahq/tugra/internal/onetime"
	"github.com/tugrahq/tugra/internal/page"
	"github.com/tugrahq/tugra/internal/ratelimit"
	"github.com/tugrahq/tugra/internal/sso"
	"github.com/tugrahq/tugra/internal/suspicious"
)

// AuthorizePath is the authorization endpoint below the issuer of a tenant.
const AuthorizePath = "/authorize"

const maxAuthorizeForm = 16 << 10

// PublicKeys returns the public keys of a tenant, and keys.ErrNotFound for a
// tenant that does not exist.
type PublicKeys func(ctx context.Context, tenant string) (jose.JSONWebKeySet, error)

// AuthorizeOptions are what the authorization endpoint needs.
type AuthorizeOptions struct {
	Pool    *pgxpool.Pool
	SSO     *sso.Service
	Logins  *login.Store
	Codes   *Codes
	Audit   *audit.Recorder
	Limiter *ratelimit.Limiter
	// ClientIP says where a request comes from.
	ClientIP *clientip.Resolver
	// Keys verifies the id_token_hint.
	Keys PublicKeys
	// Challenges keeps the sign-ins that wait at a custom login page, and the
	// requests that wait at the consent page.
	Challenges *onetime.Store
	// PublicURL is TUGRA_PUBLIC_URL, and CSRFKeys sign the token of the consent
	// form: the first one signs, all of them verify.
	PublicURL string
	CSRFKeys  [][]byte
	// Second asks for the second factor. The endpoint registers itself as the
	// source of the sign-ins of custom login pages.
	Second *login.SecondFactor
	// Providers returns the names of the providers that the tenant offers, for
	// idp_hint. Without it no hint is accepted.
	Providers func(ctx context.Context, tenant string) ([]string, error)
	// Watch, if set, asks whether a session that would be reused has to be
	// confirmed again with the second factor, because the browser is in a
	// context that the user has not used before (the setting step_up).
	Watch  *suspicious.Detector
	Logger *slog.Logger
}

// AuthorizeEndpoint answers authorization requests of every tenant. The system
// realm has none.
type AuthorizeEndpoint struct {
	o    AuthorizeOptions
	csrf page.CSRF
}

// NewAuthorizeEndpoint returns the authorization endpoint.
func NewAuthorizeEndpoint(o AuthorizeOptions) *AuthorizeEndpoint {
	e := &AuthorizeEndpoint{o: o, csrf: page.NewCSRF(o.CSRFKeys...)}
	if o.Second != nil {
		o.Second.Handle(login.SourceLoginURL, e.passedLogin)
	}
	return e
}

// Serve answers GET and POST requests to the endpoint of tenant, whose issuer is
// issuerURL.
//
// Until the redirect URI has matched one that is registered for the client,
// every error is a page and nothing is redirected. After that, errors go back
// to the application.
func (e *AuthorizeEndpoint) Serve(w http.ResponseWriter, r *http.Request, tenant, issuerURL string) {
	values, ok := requestValues(w, r, i18n.M("common.cannot_sign_in"))
	if !ok {
		return
	}
	if r.Method == http.MethodPost {
		w, r = page.SetUILocales(w, r, values.Get(i18n.ParamName), strings.HasPrefix(issuerURL, "https://"))
	}
	client, ok := e.client(w, r, tenant, values)
	if !ok {
		return
	}
	req, perr := parseAuthorize(values, client)
	if perr != nil {
		e.refuse(w, r, tenant, req, perr)
		return
	}
	e.authorize(w, r, tenant, issuerURL, client, req)
}

// authorize decides between a code, a sign-in and an error for a request that
// is valid.
func (e *AuthorizeEndpoint) authorize(w http.ResponseWriter, r *http.Request, tenant, issuerURL string, client directory.Client, req authRequest) {
	ctx := r.Context()
	// The registration of a client grants it, unless the client requires consent:
	// then issue asks the user. So without that setting prompt=consent, which
	// relying parties send to get offline_access (OpenID Connect Core, section
	// 11), asks for nothing more.
	if req.SelectAccount {
		// There is no screen to pick an account.
		e.refuse(w, r, tenant, req, &authError{Code: "interaction_required", Description: "account selection is not supported"})
		return
	}
	var hinted string
	if req.IDTokenHint != "" {
		sub, err := e.hintSubject(ctx, tenant, issuerURL, client.ID, req.IDTokenHint)
		if errors.Is(err, errBadHint) {
			e.refuse(w, r, tenant, req, invalid("the id_token_hint is not valid"))
			return
		}
		if err != nil {
			e.fail(w, r, tenant, req, "cannot verify the id_token_hint", err)
			return
		}
		hinted = sub
	}
	session, err := e.o.SSO.FromRequest(ctx, r, tenant)
	if err != nil && !errors.Is(err, sso.ErrNoSession) {
		e.fail(w, r, tenant, req, "cannot read the single sign-on session", err)
		return
	}
	// A session is of use unless the request asks for a new sign-in: with
	// prompt=login, with a max_age that the sign-in has outlived (0 always
	// has), or with a hint that names another user.
	usable := err == nil && !req.Login
	if usable && req.HasMaxAge {
		usable = req.MaxAge > 0 && session.Age <= time.Duration(req.MaxAge)*time.Second
	}
	if usable && hinted != "" {
		usable = hinted == directory.UUIDString(session.UserID)
	}
	// A session that has no second factor serves a user who has one now, or a
	// tenant that requires it now, only after a new sign-in.
	secondFactorMissing := false
	if usable && !session.UsedSecondFactor() {
		step, err := e.o.Second.Needs(ctx, tenant, session.UserID)
		if err != nil {
			e.fail(w, r, tenant, req, "cannot read the second factor", err)
			return
		}
		usable = step == login.StepNone
		secondFactorMissing = !usable
	}
	// With step_up, a session that has the second factor is not reused from a
	// network or browser that the user has not signed in from before: the user
	// signs in again, and gives the factor again. A user without a factor has
	// nothing to give.
	if usable && session.UsedSecondFactor() {
		stepUp, err := e.stepUp(ctx, tenant, session.UserID)
		if err != nil {
			e.fail(w, r, tenant, req, "cannot read the sign-in context", err)
			return
		}
		usable = !stepUp
		secondFactorMissing = stepUp
	}
	switch {
	case usable:
		if err := e.o.SSO.Touch(ctx, tenant, session.ID); err != nil {
			e.o.Logger.Warn("cannot touch the single sign-on session", "tenant", logsafe.Clean(tenant), "error", err.Error())
		}
		e.issue(w, r, tenant, req, session)
	case req.None && secondFactorMissing:
		e.refuse(w, r, tenant, req, &authError{Code: "login_required", Description: "the user has to sign in again with a second factor"})
	case req.None:
		e.refuse(w, r, tenant, req, &authError{Code: "login_required", Description: "the user has to sign in"})
	case req.IDPHint != "":
		// The hint beats the login_url of the client: the application asked for
		// the provider, and the user did not have to leave it.
		e.startSocial(w, r, tenant, issuerURL, req, hinted)
	case client.LoginURL != "":
		e.startCustomLogin(w, r, tenant, client, req, hinted)
	default:
		e.signIn(w, r, tenant, issuerURL, req, hinted)
	}
}

// stepUp says whether the second factor has to be given again for a session
// that has it.
func (e *AuthorizeEndpoint) stepUp(ctx context.Context, tenant string, user pgtype.UUID) (bool, error) {
	unfamiliar, err := e.o.Watch.StepUp(ctx, tenant, user)
	if err != nil || !unfamiliar {
		return false, err
	}
	step, err := e.o.Second.Needs(ctx, tenant, user)
	return step == login.StepVerify, err
}

// Continue goes on with a request after the sign-in page has signed the user
// in. It is the continuation of the page. The request waited in the store, so it
// is checked again against the client as it is now.
func (e *AuthorizeEndpoint) Continue(w http.ResponseWriter, r *http.Request, c login.Completed) {
	req, ok := e.resume(w, r, c.Tenant, c.Request.ClientID, c.Request.Data)
	if !ok {
		return
	}
	// It parsed in resume.
	stored, _ := url.ParseQuery(string(c.Request.Data))
	if hinted := stored.Get(hintedUser); hinted != "" && hinted != directory.UUIDString(c.Session.UserID) {
		e.refuse(w, r, c.Tenant, req, &authError{Code: "login_required", Description: "another user signed in than the id_token_hint names"})
		return
	}
	e.issue(w, r, c.Tenant, req, c.Session)
}

// resume reads a request that waited for a sign-in and checks it against the
// client as it is now. It answers and returns false if the request cannot go on.
func (e *AuthorizeEndpoint) resume(w http.ResponseWriter, r *http.Request, tenant, clientID string, data []byte) (authRequest, bool) {
	values, err := url.ParseQuery(string(data))
	if err != nil {
		e.o.Logger.Error("a stored sign-in request cannot be read", "tenant", logsafe.Clean(tenant))
		page.Error(w, http.StatusBadRequest, i18n.M("common.cannot_sign_in"), i18n.M("saml.bad_request"))
		return authRequest{}, false
	}
	client, err := directory.GetClient(r.Context(), e.o.Pool, tenant, clientID)
	if err != nil && !errors.Is(err, directory.ErrNotFound) {
		e.fail(w, r, tenant, authRequest{}, "cannot read the client", err)
		return authRequest{}, false
	}
	values.Set("client_id", client.ID)
	req, perr := parseAuthorize(values, client)
	if err != nil || client.ID != clientID || (perr != nil && perr.Page) {
		page.Error(w, http.StatusBadRequest, i18n.M("common.cannot_sign_in"), i18n.M("signin.app_disabled"))
		return authRequest{}, false
	}
	if perr != nil {
		e.refuse(w, r, tenant, req, perr)
		return authRequest{}, false
	}
	return req, true
}

// issue answers a request for a user who is signed in. Every way of signing in
// ends here, so a client that requires consent gets its code only after the
// user granted the scopes.
func (e *AuthorizeEndpoint) issue(w http.ResponseWriter, r *http.Request, tenant string, req authRequest, session sso.Session) {
	if req.RequireConsent {
		granted, err := e.consented(r.Context(), tenant, req, session.UserID)
		if err != nil {
			e.fail(w, r, tenant, req, "cannot read the consent", err)
			return
		}
		if !granted || req.Consent {
			if req.None {
				e.refuse(w, r, tenant, req, &authError{Code: "consent_required", Description: "the user has to consent"})
				return
			}
			e.askConsent(w, r, tenant, req, session)
			return
		}
	}
	e.mint(w, r, tenant, req, session)
}

// mint makes the code and sends the browser back to the application.
func (e *AuthorizeEndpoint) mint(w http.ResponseWriter, r *http.Request, tenant string, req authRequest, session sso.Session) {
	code, err := e.o.Codes.Issue(r.Context(), tenant, Code{
		ClientID: req.ClientID, UserID: session.UserID, RedirectURI: req.RedirectURI, Scopes: req.Scopes, Nonce: req.Nonce,
		CodeChallenge: req.CodeChallenge, SSOSessionID: session.ID, AuthTime: session.AuthTime,
	})
	if err != nil {
		e.fail(w, r, tenant, req, "cannot issue an authorization code", err)
		return
	}
	e.o.Audit.Record(r.Context(), audit.Event{
		Tenant: tenant, Action: "authorization.code_issue", Outcome: audit.Success,
		Actor:   audit.Actor{Type: audit.User, ID: directory.UUIDString(session.UserID), Realm: tenant},
		Target:  audit.Target{Type: "client", ID: req.ClientID},
		Details: map[string]any{"scopes": req.Scopes},
	})
	redirect(w, r, req.RedirectURI, url.Values{"code": {code}}, req.State)
}

// signIn keeps the request and sends the browser to the sign-in page.
func (e *AuthorizeEndpoint) signIn(w http.ResponseWriter, r *http.Request, tenant, issuerURL string, req authRequest, hinted string) {
	id, ok := e.store(w, r, tenant, req, hinted)
	if !ok {
		return
	}
	page.Headers(w)
	w.Header().Set("Location", issuerURL+login.Path+"?"+url.Values{"request": {id}}.Encode())
	w.WriteHeader(redirectStatus(r))
}

// startSocial keeps the request and sends the browser to the provider named by
// idp_hint, through the start of the sign-in with it.
func (e *AuthorizeEndpoint) startSocial(w http.ResponseWriter, r *http.Request, tenant, issuerURL string, req authRequest, hinted string) {
	var offered []string
	if e.o.Providers != nil {
		var err error
		if offered, err = e.o.Providers(r.Context(), tenant); err != nil {
			e.fail(w, r, tenant, req, "cannot read the identity providers", err)
			return
		}
	}
	if !slices.Contains(offered, req.IDPHint) {
		e.refuse(w, r, tenant, req, invalid(unavailableHint))
		return
	}
	id, ok := e.store(w, r, tenant, req, hinted)
	if !ok {
		return
	}
	page.Headers(w)
	w.Header().Set("Location", issuerURL+login.SocialPath+"/"+req.IDPHint+"?"+url.Values{"request": {id}, "origin": {"app"}}.Encode())
	w.WriteHeader(redirectStatus(r))
}

// Deny answers a request that waited for a sign-in with an error to the
// application, for a sign-in that did not work and that the user did not start
// on the sign-in page. The request is checked against the client as it is now.
func (e *AuthorizeEndpoint) Deny(w http.ResponseWriter, r *http.Request, tenant string, stored login.Request, code, description string) {
	req, ok := e.resume(w, r, tenant, stored.ClientID, stored.Data)
	if !ok {
		return
	}
	e.refuse(w, r, tenant, req, &authError{Code: code, Description: description})
}

// store limits and keeps the request, and returns its id. It answers and returns
// false if it cannot.
func (e *AuthorizeEndpoint) store(w http.ResponseWriter, r *http.Request, tenant string, req authRequest, hinted string) (string, bool) {
	// Each request is a row for 15 minutes, and anybody can make one: they are
	// limited per address and per tenant before the row is written. The
	// application gets an error that it can show, as for a custom login page.
	if _, err := e.o.Limiter.Allow(r.Context(), ratelimit.LoginRequest, tenant, ratelimit.Subjects{Source: e.o.ClientIP.Addr(r)}); err != nil {
		var limited *ratelimit.LimitedError
		if !errors.As(err, &limited) {
			e.fail(w, r, tenant, req, "cannot count the sign-in request", err)
			return "", false
		}
		e.refuse(w, r, tenant, req, &authError{Code: "temporarily_unavailable", Description: "too many sign-in requests, try again later"})
		return "", false
	}
	data := req.stored()
	if hinted != "" {
		data = append(data, "&"+url.Values{hintedUser: {hinted}}.Encode()...)
	}
	if req.Login || req.HasMaxAge {
		fresh := url.Values{login.ReauthParam: {"1"}}
		if !req.Login && req.MaxAge > 0 {
			fresh.Set(login.ReauthMaxAgeParam, strconv.FormatInt(int64(req.MaxAge), 10))
		}
		data = append(data, "&"+fresh.Encode()...)
	}
	id, err := e.o.Logins.Create(r.Context(), tenant, login.Request{ClientID: req.ClientID, LoginHint: req.LoginHint, Data: data})
	if err != nil {
		e.fail(w, r, tenant, req, "cannot store the sign-in request", err)
		return "", false
	}
	return id, true
}

// client finds the client of the request, or answers with a page.
func (e *AuthorizeEndpoint) client(w http.ResponseWriter, r *http.Request, tenant string, values url.Values) (directory.Client, bool) {
	id, ok := single(values, "client_id")
	if !ok || id == "" || !plainText(id, maxClientID) {
		page.Error(w, http.StatusBadRequest, i18n.M("common.cannot_sign_in"), i18n.M("oauth.no_app"))
		return directory.Client{}, false
	}
	client, err := directory.GetClient(r.Context(), e.o.Pool, tenant, id)
	if errors.Is(err, directory.ErrNotFound) {
		page.Error(w, http.StatusBadRequest, i18n.M("common.cannot_sign_in"), i18n.M("oauth.unknown_app"))
		return directory.Client{}, false
	}
	if err != nil {
		e.fail(w, r, tenant, authRequest{}, "cannot read the client", err)
		return directory.Client{}, false
	}
	return client, true
}

// refuse answers a request that is not valid or cannot be served: with a page
// as long as the redirect URI is not trusted, and with a redirect after.
func (e *AuthorizeEndpoint) refuse(w http.ResponseWriter, r *http.Request, tenant string, req authRequest, err *authError) {
	if err.Page {
		page.Error(w, http.StatusBadRequest, i18n.M("common.cannot_sign_in"), i18n.M("oauth.request_invalid", "reason", err.Reason))
		return
	}
	e.auditFailure(r, tenant, req.ClientID, err.Code)
	redirect(w, r, req.RedirectURI, url.Values{"error": {err.Code}, "error_description": {err.Description}}, req.State)
}

// fail logs an error of ours and answers server_error, to the application if its
// redirect URI is trusted, and with a page otherwise.
func (e *AuthorizeEndpoint) fail(w http.ResponseWriter, r *http.Request, tenant string, req authRequest, message string, err error) {
	e.o.Logger.Error(message, "tenant", logsafe.Clean(tenant), "error", err.Error())
	if req.RedirectURI == "" {
		page.Error(w, http.StatusInternalServerError, i18n.M("common.wrong_title"), i18n.M("common.try_moment"))
		return
	}
	e.refuse(w, r, tenant, req, &authError{Code: "server_error", Description: "the server could not answer the request"})
}

// auditFailure records a request that failed after its redirect URI was
// trusted. Only a few are recorded for each address.
func (e *AuthorizeEndpoint) auditFailure(r *http.Request, tenant, clientID, reason string) {
	ctx := r.Context()
	if _, err := e.o.Limiter.Allow(ctx, ratelimit.AuthorizationFailure, tenant, ratelimit.Subjects{Source: e.o.ClientIP.Addr(r)}); err != nil {
		var limited *ratelimit.LimitedError
		if !errors.As(err, &limited) {
			e.o.Logger.Error("cannot count a failed authorization request", "tenant", logsafe.Clean(tenant), "error", err.Error())
		}
		return
	}
	e.o.Audit.Record(ctx, audit.Event{
		Tenant: tenant, Action: "authorization.code_issue", Outcome: audit.Failure,
		Actor:   audit.Actor{Type: audit.Anonymous, Realm: tenant},
		Target:  audit.Target{Type: "client", ID: clientID},
		Details: map[string]any{"reason": reason},
	})
}

// errBadHint says that an id_token_hint cannot be used.
var errBadHint = errors.New("the id_token_hint is not valid")

// hintSubject checks an id_token_hint and returns its subject. The token has to
// be an ID token of this issuer, signed with one of its keys, for this client.
// It may have expired: the hint says who the application expects, nothing more.
func (e *AuthorizeEndpoint) hintSubject(ctx context.Context, tenant, issuerURL, clientID, hint string) (string, error) {
	tok, err := jwt.ParseSigned(hint, []jose.SignatureAlgorithm{jose.RS256})
	if err != nil {
		return "", errBadHint
	}
	for _, h := range tok.Headers {
		// An access token is not an ID token.
		if typ, _ := h.ExtraHeaders[jose.HeaderType].(string); strings.EqualFold(typ, "at+jwt") {
			return "", errBadHint
		}
	}
	set, err := e.o.Keys(ctx, tenant)
	if errors.Is(err, keys.ErrNotFound) {
		return "", errBadHint
	}
	if err != nil {
		return "", err
	}
	var claims jwt.Claims
	if err := tok.Claims(set, &claims); err != nil || claims.Issuer != issuerURL || claims.Subject == "" || !slices.Contains(claims.Audience, clientID) {
		return "", errBadHint
	}
	return claims.Subject, nil
}

// redirect sends the browser to uri with extra parameters and the state. The
// URI has matched a registered one, so it is an absolute http or https URI
// without a fragment.
func redirect(w http.ResponseWriter, r *http.Request, uri string, params url.Values, state string) {
	if state != "" {
		params.Set("state", state)
	}
	sep := "?"
	if strings.Contains(uri, "?") {
		sep = "&"
	}
	page.Headers(w)
	w.Header().Set("Location", uri+sep+params.Encode())
	w.WriteHeader(redirectStatus(r))
}

// redirectStatus is 303 after a POST, so that browsers follow with a GET.
func redirectStatus(r *http.Request) int {
	if r.Method == http.MethodPost {
		return http.StatusSeeOther
	}
	return http.StatusFound
}

// requestValues returns the parameters of the request: the query of a GET, and
// the body of a POST, which is a small URL-encoded form (OpenID Connect Core,
// section 3.1.2.1). It answers with a page and returns false for anything else.
func requestValues(w http.ResponseWriter, r *http.Request, title i18n.Msg) (url.Values, bool) {
	bad := func(status int, message i18n.Msg) (url.Values, bool) {
		page.Error(w, status, title, message)
		return nil, false
	}
	if r.Method != http.MethodPost {
		return r.URL.Query(), true
	}
	if mediaType, _, err := mime.ParseMediaType(r.Header.Get("Content-Type")); err != nil || mediaType != "application/x-www-form-urlencoded" {
		return bad(http.StatusBadRequest, i18n.M("common.request_invalid"))
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxAuthorizeForm))
	if err != nil {
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			return bad(http.StatusRequestEntityTooLarge, i18n.M("common.request_large"))
		}
		return bad(http.StatusBadRequest, i18n.M("common.request_invalid"))
	}
	values, err := url.ParseQuery(string(body))
	if err != nil {
		return bad(http.StatusBadRequest, i18n.M("common.request_invalid"))
	}
	return values, true
}
