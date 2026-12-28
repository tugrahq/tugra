package oauth

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/tugrahq/tugra/internal/i18n"

	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgtype"

	"github.com/tugrahq/tugra/internal/audit"
	"github.com/tugrahq/tugra/internal/directory"
	"github.com/tugrahq/tugra/internal/login"
	"github.com/tugrahq/tugra/internal/logsafe"
	"github.com/tugrahq/tugra/internal/onetime"
	"github.com/tugrahq/tugra/internal/page"
	"github.com/tugrahq/tugra/internal/ratelimit"
	"github.com/tugrahq/tugra/internal/session"
	"github.com/tugrahq/tugra/internal/sso"
)

// A client with a login_url signs its users in itself. The authorization
// endpoint keeps the request behind a login challenge and sends the browser to
// the application with it. The application, as the login_client, accepts or
// rejects the challenge, and gets a URL of Tugra with a login verifier. The
// browser follows it, and Tugra goes on with the request if the browser is the
// one that started it, which a cookie tells.

const (
	// LoginChallengePath is one login challenge below the issuer of a tenant.
	LoginChallengePath = "/login-challenges/{challenge}"
	// LoginCompletePath is where the browser comes back to after the application
	// answered a challenge.
	LoginCompletePath = "/login/complete"

	// LoginChallengeTTL is how long the application has to answer a challenge.
	LoginChallengeTTL = 15 * time.Minute
	// loginVerifierTTL is how long the browser has to come back after the answer.
	loginVerifierTTL = 2 * time.Minute

	challengePurpose = "login_challenge"
	verifierPurpose  = "login_verifier"

	// clockSkew is how far the clock of an application may be off.
	clockSkew       = time.Minute
	maxLoginBody    = 16 << 10
	maxLoginContext = 2 << 10
)

// rejections are the errors an application may answer a challenge with.
var rejections = map[string]string{
	"access_denied":           "the application refused the sign-in",
	"login_required":          "the user has to sign in",
	"interaction_required":    "the sign-in needs an interaction that did not happen",
	"temporarily_unavailable": "the sign-in of this application is not available",
}

// pendingLogin is what a login challenge, and then a login verifier, carries. It
// holds no secret: the binding cookie is kept as a hash.
type pendingLogin struct {
	ClientID  string `json:"client_id"`
	Request   []byte `json:"request"`
	LoginHint string `json:"login_hint,omitempty"`
	// CookieID and Binding name the binding cookie and hash its value.
	CookieID string `json:"cookie_id"`
	Binding  []byte `json:"binding"`
	// ForceLogin and MaxAge are the wishes of the request about how old the
	// sign-in may be. Subject is the user that the id_token_hint names.
	ForceLogin bool   `json:"force_login,omitempty"`
	MaxAge     *int64 `json:"max_age,omitempty"`
	Subject    string `json:"subject,omitempty"`

	// The answer of the application: the client that gave it, and an error or
	// who signed in.
	LoginClient string    `json:"login_client,omitempty"`
	Error       string    `json:"error,omitempty"`
	UserID      string    `json:"user_id,omitempty"`
	AuthTime    time.Time `json:"auth_time,omitzero"`
	Context     []byte    `json:"context,omitempty"`
	// Epoch is the SessionEpoch of the user when the application answered.
	Epoch int64 `json:"epoch,omitempty"`
}

// startCustomLogin keeps the request and sends the browser to the login_url of
// the client.
func (e *AuthorizeEndpoint) startCustomLogin(w http.ResponseWriter, r *http.Request, tenant string, client directory.Client, req authRequest, hinted string) {
	ctx := r.Context()
	unavailable := &authError{Code: "temporarily_unavailable", Description: "the sign-in of this application is not available"}
	// Nobody is sent to an application that cannot answer the challenge. The
	// database does not keep login_client and the client in step.
	loginClient, err := directory.GetClient(ctx, e.o.Pool, tenant, client.LoginClient)
	if err != nil && !errors.Is(err, directory.ErrNotFound) {
		e.fail(w, r, tenant, req, "cannot read the login client", err)
		return
	}
	if err != nil || loginClient.Public || loginClient.Disabled {
		e.o.Logger.Error("the login_client of a client cannot be used", "tenant", logsafe.Clean(tenant), "client", logsafe.Clean(client.ID))
		e.refuse(w, r, tenant, req, unavailable)
		return
	}
	if _, err := e.o.Limiter.Allow(ctx, ratelimit.LoginChallenge, tenant, ratelimit.Subjects{Source: e.o.ClientIP.Addr(r)}); err != nil {
		var limited *ratelimit.LimitedError
		if !errors.As(err, &limited) {
			e.fail(w, r, tenant, req, "cannot count the sign-in", err)
			return
		}
		e.refuse(w, r, tenant, req, unavailable)
		return
	}
	value := make([]byte, 32)
	_, _ = rand.Read(value) // never fails since Go 1.24
	cookie := base64.RawURLEncoding.EncodeToString(value)
	id := make([]byte, 8)
	_, _ = rand.Read(id)
	pending := pendingLogin{
		ClientID: client.ID, Request: req.stored(), LoginHint: req.LoginHint,
		CookieID: hex.EncodeToString(id), Binding: hashOf(cookie),
		ForceLogin: req.Login, Subject: hinted,
	}
	if req.HasMaxAge {
		pending.MaxAge = &req.MaxAge
	}
	challenge, err := e.issuePending(ctx, tenant, challengePurpose, client.ID, LoginChallengeTTL, pending)
	if err != nil {
		e.fail(w, r, tenant, req, "cannot store the sign-in request", err)
		return
	}
	e.o.Audit.Record(ctx, audit.Event{
		Tenant: tenant, Action: "login_challenge.create", Outcome: audit.Success,
		Actor:  audit.Actor{Type: audit.Anonymous, Realm: tenant},
		Target: audit.Target{Type: "client", ID: client.ID},
	})
	// The cookie outlives the challenge and the verifier that follows it.
	http.SetCookie(w, e.o.SSO.Cookies().Binding(tenant, pending.CookieID, cookie, LoginChallengeTTL+loginVerifierTTL))
	sep := "?"
	if strings.Contains(client.LoginURL, "?") {
		sep = "&"
	}
	page.Headers(w)
	w.Header().Set("Location", client.LoginURL+sep+url.Values{"login_challenge": {challenge}}.Encode())
	w.WriteHeader(redirectStatus(r))
}

func (e *AuthorizeEndpoint) issuePending(ctx context.Context, tenant, purpose, subject string, ttl time.Duration, pending pendingLogin) (string, error) {
	data, err := json.Marshal(pending)
	if err != nil {
		return "", err
	}
	return e.o.Challenges.Issue(ctx, onetime.Params{Tenant: tenant, Purpose: purpose, Subject: subject, TTL: ttl, Data: data})
}

// challenge is a login challenge that the caller may answer.
type challenge struct {
	onetime.Pending
	login       pendingLogin
	client      directory.Client // whose user signs in
	loginClient directory.Client // who answers
	token       string
}

// LoginChallenge tells the application what the challenge asks for.
func (e *AuthorizeEndpoint) LoginChallenge(w http.ResponseWriter, r *http.Request, tenant, _ string) {
	c, ok := e.openChallenge(w, r, tenant)
	if !ok {
		return
	}
	// The request was checked when it was stored, so it parses.
	values, err := url.ParseQuery(string(c.login.Request))
	if err != nil {
		e.apiError(w, "a stored sign-in request cannot be read", tenant, err)
		return
	}
	prompt := []string{}
	if c.login.ForceLogin {
		prompt = append(prompt, "login")
	}
	type client struct {
		ID   string `json:"client_id"`
		Name string `json:"name"`
	}
	writeJSON(w, http.StatusOK, struct {
		Client    client   `json:"client"`
		Scopes    []string `json:"scopes"`
		Prompt    []string `json:"prompt"`
		MaxAge    *int64   `json:"max_age,omitempty"`
		LoginHint string   `json:"login_hint,omitempty"`
		Subject   string   `json:"subject,omitempty"`
	}{client{c.client.ID, c.client.Name}, strings.Fields(values.Get("scope")), prompt, c.login.MaxAge, c.login.LoginHint, c.login.Subject})
}

// AcceptLogin records who signed in at the application.
func (e *AuthorizeEndpoint) AcceptLogin(w http.ResponseWriter, r *http.Request, tenant, issuerURL string) {
	c, ok := e.openChallenge(w, r, tenant)
	if !ok {
		return
	}
	var body struct {
		Subject  string          `json:"subject"`
		AuthTime int64           `json:"auth_time"`
		Context  json.RawMessage `json:"context"`
	}
	if !readLoginBody(w, r, &body) {
		return
	}
	loginContext, ok := parseLoginContext(body.Context)
	if !ok {
		apiFail(w, http.StatusBadRequest, "invalid_request", "context has to be a JSON object of at most 2048 bytes")
		return
	}
	settings, err := directory.GetSessionSettings(r.Context(), e.o.Pool, tenant)
	if err != nil {
		e.apiError(w, "cannot read the session settings", tenant, err)
		return
	}
	authTime := time.Unix(body.AuthTime, 0).UTC()
	// A sign-in that is older than a session may live starts no session.
	if body.AuthTime <= 0 || authTime.After(c.Now.Add(clockSkew)) || authTime.Before(c.Now.Add(-settings.SSOMax)) {
		apiFail(w, http.StatusBadRequest, "invalid_request", "auth_time has to be the time of the sign-in in seconds, not in the future and not older than a session may be")
		return
	}
	if !freshEnough(c.login, c.Issued, authTime) {
		apiFail(w, http.StatusBadRequest, "login_required", "the application asks for a newer sign-in: sign the user in again")
		return
	}
	user, err := e.subject(r.Context(), tenant, body.Subject)
	if err != nil && !errors.Is(err, directory.ErrNotFound) {
		e.apiError(w, "cannot read the user", tenant, err)
		return
	}
	if err != nil || (c.login.Subject != "" && c.login.Subject != user.Subject()) {
		e.recordLogin(r, tenant, "login_challenge.accept", audit.Failure, c, audit.Target{Type: "client", ID: c.client.ID}, "invalid_subject")
		apiFail(w, http.StatusBadRequest, "invalid_subject", "the subject is not an active user of the tenant, or not the one the application asked for")
		return
	}
	privileged, err := directory.HoldsManagementPermission(r.Context(), e.o.Pool, tenant, user.ID)
	if err != nil {
		e.apiError(w, "cannot read the permissions of the user", tenant, err)
		return
	}
	if privileged {
		e.recordLogin(r, tenant, "login_challenge.accept", audit.Failure, c, audit.Target{Type: "user", ID: user.Subject()}, "privileged_subject")
		apiFail(w, http.StatusBadRequest, "invalid_subject", "the subject holds permissions of Tugra and has to sign in on the pages of Tugra")
		return
	}
	pending := c.login
	pending.UserID, pending.AuthTime, pending.Context = user.Subject(), authTime, loginContext
	pending.Epoch = user.SessionEpoch
	pending.LoginClient = c.loginClient.ID
	// The verifier belongs to the user, so that a change that ends the access of
	// the user also removes it.
	e.answerChallenge(w, r, tenant, issuerURL, c, "login_challenge.accept", user.Subject(), pending, audit.Target{Type: "user", ID: user.Subject()})
}

// RejectLogin records that the application did not sign the user in.
func (e *AuthorizeEndpoint) RejectLogin(w http.ResponseWriter, r *http.Request, tenant, issuerURL string) {
	c, ok := e.openChallenge(w, r, tenant)
	if !ok {
		return
	}
	var body struct {
		Error string `json:"error"`
	}
	if !readLoginBody(w, r, &body) {
		return
	}
	if _, known := rejections[body.Error]; !known {
		apiFail(w, http.StatusBadRequest, "invalid_request", "error has to be access_denied, login_required, interaction_required or temporarily_unavailable")
		return
	}
	pending := c.login
	pending.Error = body.Error
	e.answerChallenge(w, r, tenant, issuerURL, c, "login_challenge.reject", c.client.ID, pending, audit.Target{Type: "client", ID: c.client.ID})
}

// answerChallenge uses the challenge up and gives the application the URL that
// the browser has to follow.
func (e *AuthorizeEndpoint) answerChallenge(w http.ResponseWriter, r *http.Request, tenant, issuerURL string, c challenge, action, subject string, pending pendingLogin, target audit.Target) {
	if _, err := e.o.Challenges.Consume(r.Context(), tenant, challengePurpose, c.token); errors.Is(err, onetime.ErrInvalid) {
		apiFail(w, http.StatusNotFound, "not_found", "")
		return
	} else if err != nil {
		e.apiError(w, "cannot use the login challenge", tenant, err)
		return
	}
	verifier, err := e.issuePending(r.Context(), tenant, verifierPurpose, subject, loginVerifierTTL, pending)
	if err != nil {
		e.apiError(w, "cannot store the answer to the login challenge", tenant, err)
		return
	}
	e.recordLogin(r, tenant, action, audit.Success, c, target, pending.Error)
	writeJSON(w, http.StatusOK, map[string]string{"redirect_to": issuerURL + LoginCompletePath + "?" + url.Values{"login_verifier": {verifier}}.Encode()})
}

func (e *AuthorizeEndpoint) recordLogin(r *http.Request, tenant, action, outcome string, c challenge, target audit.Target, reason string) {
	details := map[string]any{"client": c.client.ID}
	if reason != "" {
		details["reason"] = reason
	}
	e.o.Audit.Record(r.Context(), audit.Event{
		Tenant: tenant, Action: action, Outcome: outcome,
		Actor:  audit.Actor{Type: audit.Client, ID: c.loginClient.ID, Realm: tenant},
		Target: target, Details: details,
	})
}

// openChallenge authenticates the caller and returns the challenge of the
// request if the caller is the login_client of its client. It answers and
// returns false otherwise. A challenge of another client is not told apart from
// one that does not exist.
func (e *AuthorizeEndpoint) openChallenge(w http.ResponseWriter, r *http.Request, tenant string) (challenge, bool) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
	var c challenge
	caller, ok := e.authenticateLoginClient(w, r, tenant)
	if !ok {
		return c, false
	}
	c.loginClient, c.token = caller, r.PathValue("challenge")
	pending, err := e.o.Challenges.Peek(r.Context(), tenant, challengePurpose, c.token)
	if errors.Is(err, onetime.ErrInvalid) {
		apiFail(w, http.StatusNotFound, "not_found", "")
		return c, false
	}
	if err == nil {
		err = json.Unmarshal(pending.Data, &c.login)
	}
	if err != nil {
		e.apiError(w, "cannot read the login challenge", tenant, err)
		return c, false
	}
	c.Pending = pending
	// The client as it is now decides who may answer.
	c.client, err = directory.GetClient(r.Context(), e.o.Pool, tenant, c.login.ClientID)
	if err != nil && !errors.Is(err, directory.ErrNotFound) {
		e.apiError(w, "cannot read the client", tenant, err)
		return c, false
	}
	if err != nil || c.client.Disabled || c.client.LoginURL == "" || c.client.LoginClient != caller.ID {
		apiFail(w, http.StatusNotFound, "not_found", "")
		return c, false
	}
	return c, true
}

// authenticateLoginClient checks the HTTP Basic authentication of a
// confidential client, under the limits of the token endpoint.
func (e *AuthorizeEndpoint) authenticateLoginClient(w http.ResponseWriter, r *http.Request, tenant string) (directory.Client, bool) {
	refused := func() (directory.Client, bool) {
		w.Header().Set("WWW-Authenticate", `Basic realm="tugra"`)
		apiFail(w, http.StatusUnauthorized, "invalid_client", "")
		return directory.Client{}, false
	}
	id, secret, ok := r.BasicAuth()
	if !ok {
		return refused()
	}
	// Credentials are form-encoded in the header, as at the token endpoint.
	id, idErr := url.QueryUnescape(id)
	secret, secretErr := url.QueryUnescape(secret)
	if idErr != nil || secretErr != nil || id == "" || secret == "" || !plainText(id, maxClientID) {
		return refused()
	}
	check, err := e.o.Limiter.Check(r.Context(), ratelimit.TokenClient, tenant, ratelimit.Subjects{User: id, Source: e.o.ClientIP.Addr(r)})
	var limited *ratelimit.LimitedError
	tooMany := func() (directory.Client, bool) {
		w.Header().Set("Retry-After", strconv.Itoa(limited.Seconds()))
		apiFail(w, http.StatusTooManyRequests, "too_many_attempts", "")
		return directory.Client{}, false
	}
	switch {
	case errors.As(err, &limited):
		return tooMany()
	case err != nil:
		e.apiError(w, "cannot count the client authentication", tenant, err)
		return directory.Client{}, false
	}
	defer check.Done()
	client, err := directory.AuthenticateClient(r.Context(), e.o.Pool, tenant, id, secret)
	if errors.Is(err, directory.ErrBadCredentials) {
		err = check.Failed(r.Context())
		var pgErr *pgconn.PgError
		switch {
		case errors.As(err, &limited):
			return tooMany()
		case err == nil || (errors.As(err, &pgErr) && pgErr.Code == "23503"): // there is no such tenant
			return refused()
		}
		e.apiError(w, "cannot count the client authentication", tenant, err)
		return directory.Client{}, false
	}
	if err == nil {
		err = check.Succeeded(r.Context())
	}
	if err != nil {
		e.apiError(w, "cannot authenticate the client", tenant, err)
		return directory.Client{}, false
	}
	return client, true
}

// subject returns the active user of tenant whose id is sub, and
// directory.ErrNotFound for anything else.
func (e *AuthorizeEndpoint) subject(ctx context.Context, tenant, sub string) (directory.User, error) {
	var id pgtype.UUID
	if err := id.Scan(sub); err != nil {
		return directory.User{}, directory.ErrNotFound
	}
	user, err := directory.GetUser(ctx, e.o.Pool, tenant, id)
	if err == nil && user.State != "active" {
		err = directory.ErrNotFound
	}
	return user, err
}

// freshEnough reports whether a sign-in at authTime is new enough for a request
// that was stored at issued with prompt=login or max_age.
func freshEnough(p pendingLogin, issued, authTime time.Time) bool {
	var notBefore time.Time
	switch {
	case p.ForceLogin:
		notBefore = issued
	case p.MaxAge != nil:
		notBefore = issued.Add(-time.Duration(*p.MaxAge) * time.Second)
	default:
		return true
	}
	// auth_time has whole seconds, and the clock of the application may be off.
	return !authTime.Before(notBefore.Add(-clockSkew))
}

// CompleteLogin is where the browser comes back to. It signs the user in as the
// built-in page does and goes on with the authorization request.
func (e *AuthorizeEndpoint) CompleteLogin(w http.ResponseWriter, r *http.Request, tenant, issuerURL string) {
	ctx := r.Context()
	expired := func() {
		page.Error(w, http.StatusBadRequest, i18n.M("common.cannot_sign_in"), i18n.M("signin.expired"))
	}
	serverError := func(message string, err error) {
		e.fail(w, r, tenant, authRequest{}, message, err)
	}
	verifier := r.URL.Query().Get("login_verifier")
	pending, err := e.o.Challenges.Peek(ctx, tenant, verifierPurpose, verifier)
	if errors.Is(err, onetime.ErrInvalid) {
		expired()
		return
	}
	var p pendingLogin
	if err == nil {
		err = json.Unmarshal(pending.Data, &p)
	}
	if err != nil {
		serverError("cannot read the answer to a login challenge", err)
		return
	}
	// Before the verifier is used up: only the browser that started the sign-in
	// can finish it, and no other browser can spoil it.
	cookie, err := r.Cookie(e.o.SSO.Cookies().BindingName(p.CookieID))
	if err != nil || subtle.ConstantTimeCompare(hashOf(cookie.Value), p.Binding) != 1 {
		page.Error(w, http.StatusBadRequest, i18n.M("common.cannot_sign_in"), i18n.M("login.other_browser"))
		return
	}
	if _, err := e.o.Challenges.Consume(ctx, tenant, verifierPurpose, verifier); errors.Is(err, onetime.ErrInvalid) {
		expired()
		return
	} else if err != nil {
		serverError("cannot use the answer to a login challenge", err)
		return
	}
	http.SetCookie(w, e.o.SSO.Cookies().Binding(tenant, p.CookieID, "", 0))
	req, ok := e.resume(w, r, tenant, p.ClientID, p.Request)
	if !ok {
		return
	}
	if p.Error != "" {
		e.refuse(w, r, tenant, req, &authError{Code: p.Error, Description: rejections[p.Error]})
		return
	}
	trusted, err := e.stillTrusted(ctx, tenant, p)
	if err != nil {
		e.fail(w, r, tenant, req, "cannot read the client", err)
		return
	}
	if !trusted {
		e.refuse(w, r, tenant, req, &authError{Code: "access_denied", Description: "the user may not sign in"})
		return
	}
	// The application says who signed in, not that a second factor was used:
	// Tugra asks for it itself, before any session or cookie exists.
	var userID pgtype.UUID
	if err := userID.Scan(p.UserID); err != nil {
		e.fail(w, r, tenant, req, "cannot read the user of a login challenge", err)
		return
	}
	step, err := e.o.Second.Needs(ctx, tenant, userID)
	if err != nil {
		e.fail(w, r, tenant, req, "cannot read the second factor", err)
		return
	}
	if step != login.StepNone {
		payload, err := json.Marshal(p)
		if err != nil {
			e.fail(w, r, tenant, req, "cannot keep a login challenge", err)
			return
		}
		e.o.Second.Begin(w, r, tenant, issuerURL, directory.User{ID: userID, SessionEpoch: p.Epoch}, step, login.SourceLoginURL, req.ClientID, payload)
		return
	}
	e.signedIn(w, r, tenant, req, p, session.Password)
}

// passedLogin goes on with a sign-in that the application accepted and whose
// second factor worked.
func (e *AuthorizeEndpoint) passedLogin(w http.ResponseWriter, r *http.Request, pass login.Passed) {
	var p pendingLogin
	if err := json.Unmarshal(pass.Payload, &p); err != nil {
		e.fail(w, r, pass.Tenant, authRequest{}, "cannot read a login challenge", err)
		return
	}
	req, ok := e.resume(w, r, pass.Tenant, p.ClientID, p.Request)
	if !ok {
		return
	}
	// The application may have lost the right to sign users in meanwhile.
	trusted, err := e.stillTrusted(r.Context(), pass.Tenant, p)
	if err != nil {
		e.fail(w, r, pass.Tenant, req, "cannot read the client", err)
		return
	}
	if !trusted {
		e.refuse(w, r, pass.Tenant, req, &authError{Code: "access_denied", Description: "the user may not sign in"})
		return
	}
	// The sign-in is complete now, so its time is now.
	p.AuthTime = time.Time{}
	e.signedIn(w, r, pass.Tenant, req, p, pass.AMR(session.PasswordAndTOTP))
}

// signedIn starts the single sign-on session of an accepted challenge and goes
// on with the request.
func (e *AuthorizeEndpoint) signedIn(w http.ResponseWriter, r *http.Request, tenant string, req authRequest, p pendingLogin, amr []string) {
	session, user, err := e.establish(w, r, tenant, p, amr)
	if errors.Is(err, directory.ErrNotFound) { // suspended or deleted in the meantime
		e.refuse(w, r, tenant, req, &authError{Code: "access_denied", Description: "the user may not sign in"})
		return
	}
	if err != nil {
		e.fail(w, r, tenant, req, "cannot start the single sign-on session", err)
		return
	}
	e.o.Audit.Record(r.Context(), audit.Event{
		Tenant: tenant, Action: "user.sign_in", Outcome: audit.Success,
		Actor:   audit.Actor{Type: audit.User, ID: user, Realm: tenant},
		Target:  audit.Target{Type: "user", ID: user},
		Details: map[string]any{"client": req.ClientID, "via": "login_url", "amr": amr},
	})
	e.issue(w, r, tenant, req, session)
}

// stillTrusted reports whether the application that accepted a challenge is
// still the one that signs in the users of the client, and the user is still one
// that an application may sign in: a permission of Tugra may have been granted
// since the accept.
func (e *AuthorizeEndpoint) stillTrusted(ctx context.Context, tenant string, p pendingLogin) (bool, error) {
	client, err := directory.GetClient(ctx, e.o.Pool, tenant, p.ClientID)
	if err != nil || client.LoginURL == "" || client.LoginClient != p.LoginClient {
		return false, ignoreNotFound(err)
	}
	loginClient, err := directory.GetClient(ctx, e.o.Pool, tenant, client.LoginClient)
	if err != nil {
		return false, ignoreNotFound(err)
	}
	if loginClient.Public || loginClient.Disabled {
		return false, nil
	}
	var user pgtype.UUID
	if err := user.Scan(p.UserID); err != nil {
		return false, err
	}
	privileged, err := directory.HoldsManagementPermission(ctx, e.o.Pool, tenant, user)
	return err == nil && !privileged, err
}

func ignoreNotFound(err error) error {
	if errors.Is(err, directory.ErrNotFound) {
		return nil
	}
	return err
}

// establish starts the single sign-on session of an accepted challenge and ends
// the one that the browser had.
func (e *AuthorizeEndpoint) establish(w http.ResponseWriter, r *http.Request, tenant string, p pendingLogin, amr []string) (sso.Session, string, error) {
	ctx := r.Context()
	var id pgtype.UUID
	if err := id.Scan(p.UserID); err != nil {
		return sso.Session{}, "", err
	}
	before, err := e.o.SSO.FromRequest(ctx, r, tenant)
	if err != nil && !errors.Is(err, sso.ErrNoSession) {
		e.o.Logger.Error("cannot read the single sign-on session", "tenant", logsafe.Clean(tenant), "error", err.Error())
	}
	session, err := e.o.SSO.EstablishFor(ctx, w, tenant, id, sso.SignIn{AuthTime: p.AuthTime, Context: p.Context, AMR: amr, Epoch: p.Epoch})
	if err != nil {
		return sso.Session{}, "", err
	}
	if before.ID.Valid {
		if err := e.o.SSO.Replace(ctx, tenant, before.ID, session.ID); err != nil {
			e.o.Logger.Error("cannot end the earlier single sign-on session", "tenant", logsafe.Clean(tenant), "error", err.Error())
		}
	}
	return session, p.UserID, nil
}

// readLoginBody answers and returns false unless the body is one JSON document.
func readLoginBody(w http.ResponseWriter, r *http.Request, into any) bool {
	bad := func() bool {
		apiFail(w, http.StatusBadRequest, "invalid_request", "the body is not valid")
		return false
	}
	if mediaType, _, err := mime.ParseMediaType(r.Header.Get("Content-Type")); err != nil || mediaType != "application/json" {
		apiFail(w, http.StatusBadRequest, "invalid_request", "the body has to be application/json")
		return false
	}
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxLoginBody))
	if err := decoder.Decode(into); err != nil {
		return bad()
	}
	if _, err := decoder.Token(); !errors.Is(err, io.EOF) {
		return bad()
	}
	return true
}

// parseLoginContext returns the compact form of the context of an accepted
// challenge, nil if there is none. It has to be an object that the database can
// keep, and small.
func parseLoginContext(raw json.RawMessage) ([]byte, bool) {
	if len(raw) == 0 || string(raw) == "null" {
		return nil, true
	}
	var object map[string]any
	if err := json.Unmarshal(raw, &object); err != nil || hasNUL(object) {
		return nil, false
	}
	var out bytes.Buffer
	if err := json.Compact(&out, raw); err != nil || out.Len() > maxLoginContext {
		return nil, false
	}
	return out.Bytes(), true
}

// hasNUL reports whether a string of v has a NUL character, which jsonb refuses.
func hasNUL(v any) bool {
	switch v := v.(type) {
	case string:
		return strings.ContainsRune(v, 0)
	case []any:
		return slices.ContainsFunc(v, hasNUL)
	case map[string]any:
		for k, e := range v {
			if strings.ContainsRune(k, 0) || hasNUL(e) {
				return true
			}
		}
	}
	return false
}

func hashOf(s string) []byte {
	sum := sha256.Sum256([]byte(s))
	return sum[:]
}

func (e *AuthorizeEndpoint) apiError(w http.ResponseWriter, message, tenant string, err error) {
	e.o.Logger.Error(message, "tenant", logsafe.Clean(tenant), "error", err.Error())
	apiFail(w, http.StatusInternalServerError, "server_error", "")
}

func apiFail(w http.ResponseWriter, status int, code, description string) {
	body := map[string]string{"error": code}
	if description != "" {
		body["error_description"] = description
	}
	writeJSON(w, status, body)
}

func writeJSON(w http.ResponseWriter, status int, body any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(body)
}
