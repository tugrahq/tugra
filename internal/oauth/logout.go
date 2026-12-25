package oauth

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"net/url"
	"slices"
	"strings"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/tugrahq/tugra/internal/audit"
	"github.com/tugrahq/tugra/internal/directory"
	"github.com/tugrahq/tugra/internal/keys"
	"github.com/tugrahq/tugra/internal/logsafe"
	"github.com/tugrahq/tugra/internal/page"
	"github.com/tugrahq/tugra/internal/session"
	"github.com/tugrahq/tugra/internal/sso"
)

// LogoutPath is the end session endpoint below the issuer of a tenant.
const LogoutPath = "/logout"

const (
	maxLogoutURI = 2048
	logoutTitle  = "Cannot sign out"
)

// LogoutOptions are what the end session endpoint needs. All of them are
// required.
type LogoutOptions struct {
	Pool     *pgxpool.Pool
	SSO      *sso.Service
	Sessions *session.Service
	Audit    *audit.Recorder
	// Keys verifies the id_token_hint.
	Keys PublicKeys
	// PublicURL is TUGRA_PUBLIC_URL, where the confirmation form must come from.
	PublicURL string
	// CSRFKeys sign the token of the confirmation form. The first one signs, all of
	// them are accepted.
	CSRFKeys [][]byte
	Logger   *slog.Logger
}

// LogoutEndpoint is RP-initiated logout of OpenID Connect for every tenant. The
// system realm has none.
type LogoutEndpoint struct {
	o    LogoutOptions
	csrf page.CSRF
}

// NewLogoutEndpoint returns the end session endpoint.
func NewLogoutEndpoint(o LogoutOptions) *LogoutEndpoint {
	return &LogoutEndpoint{o: o, csrf: page.NewCSRF(o.CSRFKeys...)}
}

var (
	confirmPage = page.MustParse(`{{define "content"}}<h1>Sign out</h1>
<p>Do you want to sign out? You will be signed out of every application that you opened with this sign-in.</p>
<form method="post" action="logout">
{{if .Client}}<input type="hidden" name="client_id" value="{{.Client}}">
{{end}}{{if .Redirect}}<input type="hidden" name="post_logout_redirect_uri" value="{{.Redirect}}">
{{end}}{{if .State}}<input type="hidden" name="state" value="{{.State}}">
{{end}}<input type="hidden" name="csrf" value="{{.CSRF}}">
<button type="submit">Sign out</button>
</form>
{{if .Account}}<p class="after"><a href="account">Manage your account instead</a></p>
{{end}}{{end}}`)

	signedOutPage = page.MustParse(`{{define "content"}}<h1>Signed out</h1>
<p>You are signed out. You can close this window.</p>{{end}}`)
)

// logoutRequest is what the application sent. Nothing in it is trusted yet.
type logoutRequest struct {
	IDTokenHint, ClientID, RedirectURI, State string
}

// parseLogout reads the parameters of a request. It returns a message for the
// user if they are not usable: repeated, too long or with characters that have
// no place in them. Parameters that Tugra does not use are ignored, as the
// specification asks.
func parseLogout(values url.Values) (logoutRequest, string) {
	var req logoutRequest
	for _, name := range []string{"id_token_hint", "client_id", "post_logout_redirect_uri", "state"} {
		if len(values[name]) > 1 {
			return req, "the parameter " + name + " is repeated"
		}
	}
	req.IDTokenHint = values.Get("id_token_hint")
	if req.IDTokenHint != "" && !tokenText(req.IDTokenHint, maxIDTokenHint) {
		return req, "the id_token_hint is not valid"
	}
	req.ClientID = values.Get("client_id")
	if req.ClientID != "" && !plainText(req.ClientID, maxClientID) {
		return req, "the client_id is not valid"
	}
	req.RedirectURI = values.Get("post_logout_redirect_uri")
	if req.RedirectURI != "" && !plainText(req.RedirectURI, maxLogoutURI) {
		return req, "the post_logout_redirect_uri is not valid"
	}
	req.State = values.Get("state")
	if req.State != "" && !plainText(req.State, maxState) {
		return req, "the state is not valid"
	}
	return req, ""
}

// Serve answers GET and POST requests to the endpoint of tenant, whose issuer is
// issuerURL.
//
// With a valid id_token_hint the sign-in that it names ends at once, and the
// browser goes back to the application if the address is one that the client
// registered. Without one, nothing ends until the user says so on a page: a link
// on any site can send a browser here, and a hint is what shows that the
// application knows the user. The browser is never sent to an address that the
// client did not register.
func (e *LogoutEndpoint) Serve(w http.ResponseWriter, r *http.Request, tenant, issuerURL string) {
	values, ok := requestValues(w, r, logoutTitle)
	if !ok {
		return
	}
	if r.Method == http.MethodPost && values.Has("csrf") {
		e.confirmed(w, r, tenant, values)
		return
	}
	req, problem := parseLogout(values)
	if problem != "" {
		badLogout(w, problem)
		return
	}
	hint, err := e.verify(r.Context(), tenant, issuerURL, req.IDTokenHint)
	if err != nil && !errors.Is(err, errBadHint) {
		e.fail(w, "cannot verify the id_token_hint", tenant, err)
		return
	}
	known := err == nil
	if !known {
		hint = logoutHint{}
	}
	if known && req.ClientID != "" && req.ClientID != hint.client.ID {
		badLogout(w, "the client_id is not the one of the id_token_hint")
		return
	}
	client, redirect, ok := e.application(w, r, tenant, req, hint.client, known)
	if !ok {
		return
	}
	if known {
		e.endHinted(w, r, tenant, hint, client, redirect, req.State)
		return
	}
	// The user has to say so. If there is no sign-in, there is nothing to ask.
	current, err := e.o.SSO.FromRequest(r.Context(), r, tenant)
	if errors.Is(err, sso.ErrNoSession) {
		finishLogout(w, r, redirect, req.State)
		return
	}
	if err != nil {
		e.fail(w, "cannot read the single sign-on session", tenant, err)
		return
	}
	// The page of the account is a better place for somebody who wants to end one
	// session or to change a password.
	account, err := directory.AccountPageEnabled(r.Context(), e.o.Pool, tenant)
	if err != nil {
		e.fail(w, "cannot read the account page setting", tenant, err)
		return
	}
	data := struct {
		Client, Redirect, State, CSRF string
		Account                       bool
	}{CSRF: e.token(tenant, current.ID, client.ID, redirect, req.State), Account: account}
	if redirect != "" {
		data.Client, data.Redirect, data.State = client.ID, redirect, req.State
	}
	confirmPage.Render(w, http.StatusOK, "Sign out", data)
}

// confirmed handles the form of the confirmation page.
func (e *LogoutEndpoint) confirmed(w http.ResponseWriter, r *http.Request, tenant string, values url.Values) {
	if !page.SameOrigin(r, e.o.PublicURL) {
		page.Error(w, http.StatusForbidden, logoutTitle, "The form did not come from this site. Go back to the application and start again.")
		return
	}
	req, problem := parseLogout(values)
	if problem != "" {
		badLogout(w, problem)
		return
	}
	current, err := e.o.SSO.FromRequest(r.Context(), r, tenant)
	if err != nil && !errors.Is(err, sso.ErrNoSession) {
		e.fail(w, "cannot read the single sign-on session", tenant, err)
		return
	}
	if !e.csrf.Valid(tenant, bound(current.ID, req.ClientID, req.RedirectURI, req.State), values.Get("csrf")) {
		page.Error(w, http.StatusForbidden, logoutTitle, "The form has expired. Go back to the application and start again.")
		return
	}
	// What the page carried was signed, but the client may have changed since.
	_, redirect, ok := e.application(w, r, tenant, req, directory.Client{}, false)
	if !ok {
		return
	}
	if current.ID.Valid {
		if err := e.end(r.Context(), w, tenant, current.ID); err != nil {
			e.fail(w, "cannot end the single sign-on session", tenant, err)
			return
		}
		e.record(r, tenant, current.UserID, "sso_session", directory.UUIDString(current.ID), req.ClientID, true)
	}
	finishLogout(w, r, redirect, req.State)
}

// application finds the client that the request names and the address to go
// back to. It answers and returns false if the client is not known or the
// address is not one of its registered ones. An address without a client is not
// used. known is true if client is the client of a valid hint.
func (e *LogoutEndpoint) application(w http.ResponseWriter, r *http.Request, tenant string, req logoutRequest, hinted directory.Client, known bool) (directory.Client, string, bool) {
	client := hinted
	if !known && req.ClientID != "" {
		var err error
		client, err = directory.GetClient(r.Context(), e.o.Pool, tenant, req.ClientID)
		if errors.Is(err, directory.ErrNotFound) || err == nil && client.Disabled {
			badLogout(w, "the application is not known here")
			return client, "", false
		}
		if err != nil {
			e.fail(w, "cannot read the client", tenant, err)
			return client, "", false
		}
	}
	if client.ID == "" || req.RedirectURI == "" {
		return client, "", true
	}
	// The match is exact, and the address that goes back is the registered
	// one, never the string of the request.
	i := slices.Index(client.PostLogoutRedirectURIs, req.RedirectURI)
	if i < 0 {
		badLogout(w, "the post_logout_redirect_uri is not registered for the application")
		return client, "", false
	}
	return client, client.PostLogoutRedirectURIs[i], true
}

// hint is a valid id_token_hint.
type logoutHint struct {
	client directory.Client
	user   pgtype.UUID
	link   directory.SessionLink
	sid    string
}

// verify checks an id_token_hint. It has to be an ID token of this issuer,
// signed with one of its keys, for a client that is enabled, and name a session
// of that client and user. It may have expired and the session may have ended:
// the hint says who the application means, and it ends nothing that is not
// theirs. It returns errBadHint for anything else, also for no hint.
func (e *LogoutEndpoint) verify(ctx context.Context, tenant, issuerURL, raw string) (logoutHint, error) {
	var h logoutHint
	if raw == "" {
		return h, errBadHint
	}
	tok, err := jwt.ParseSigned(raw, []jose.SignatureAlgorithm{jose.RS256})
	if err != nil {
		return h, errBadHint
	}
	for _, header := range tok.Headers {
		// An access token is not an ID token.
		if typ, _ := header.ExtraHeaders[jose.HeaderType].(string); strings.EqualFold(typ, "at+jwt") {
			return h, errBadHint
		}
	}
	set, err := e.o.Keys(ctx, tenant)
	if errors.Is(err, keys.ErrNotFound) {
		return h, errBadHint
	}
	if err != nil {
		return h, err
	}
	var claims struct {
		jwt.Claims
		SessionID string `json:"sid"`
	}
	if err := tok.Claims(set, &claims); err != nil || claims.Issuer != issuerURL || claims.Subject == "" || len(claims.Audience) != 1 || claims.SessionID == "" {
		return h, errBadHint
	}
	if err := h.user.Scan(claims.Subject); err != nil {
		return h, errBadHint
	}
	h.sid = claims.SessionID
	h.client, err = directory.GetClient(ctx, e.o.Pool, tenant, claims.Audience[0])
	if errors.Is(err, directory.ErrNotFound) || err == nil && h.client.Disabled {
		return h, errBadHint
	}
	if err != nil {
		return h, err
	}
	h.link, err = directory.GetSessionLink(ctx, e.o.Pool, tenant, claims.SessionID)
	if errors.Is(err, directory.ErrNotFound) || err == nil && (h.link.ClientID != h.client.ID || h.link.UserID != h.user) {
		return h, errBadHint
	}
	return h, err
}

// endHinted ends the sign-in that a valid hint names, and the one of this browser
// if it is the same user's, and answers.
func (e *LogoutEndpoint) endHinted(w http.ResponseWriter, r *http.Request, tenant string, hint logoutHint, client directory.Client, redirect, state string) {
	ctx := r.Context()
	current, err := e.o.SSO.FromRequest(ctx, r, tenant)
	if err != nil && !errors.Is(err, sso.ErrNoSession) {
		e.fail(w, "cannot read the single sign-on session", tenant, err)
		return
	}
	if hint.link.SSOSessionID.Valid {
		if err := e.o.SSO.End(ctx, tenant, hint.link.SSOSessionID); err != nil {
			e.fail(w, "cannot end the single sign-on session", tenant, err)
			return
		}
	}
	var sid pgtype.UUID
	if sid.Scan(hint.sid) == nil {
		if err := e.o.Sessions.Revoke(ctx, tenant, sid); err != nil {
			e.fail(w, "cannot end the session", tenant, err)
			return
		}
	}
	// The cookie of another user's sign-in is theirs, not the application's to end.
	if current.ID.Valid && current.UserID == hint.user {
		if err := e.end(ctx, w, tenant, current.ID); err != nil {
			e.fail(w, "cannot end the single sign-on session", tenant, err)
			return
		}
	}
	e.record(r, tenant, hint.user, "session", hint.sid, client.ID, false)
	finishLogout(w, r, redirect, state)
}

// end ends the single sign-on session of the browser and forgets the cookie.
func (e *LogoutEndpoint) end(ctx context.Context, w http.ResponseWriter, tenant string, id pgtype.UUID) error {
	if err := e.o.SSO.End(ctx, tenant, id); err != nil {
		return err
	}
	e.o.SSO.Forget(w, tenant)
	return nil
}

// record audits the sign-out. The event names the user, the client of the
// request if there is one, and nothing the request carried.
func (e *LogoutEndpoint) record(r *http.Request, tenant string, user pgtype.UUID, targetType, target, client string, confirmed bool) {
	details := map[string]any{"via": "logout", "confirmed": confirmed}
	if client != "" {
		details["client"] = client
	}
	subject := directory.UUIDString(user)
	e.o.Audit.Record(r.Context(), audit.Event{
		Tenant: tenant, Action: "session.end", Outcome: audit.Success,
		Actor:   audit.Actor{Type: audit.User, ID: subject, Realm: tenant},
		Target:  audit.Target{Type: targetType, ID: target},
		Details: details,
	})
}

// token returns the token of the confirmation form for the sign-in of the
// browser and what the form carries.
func (e *LogoutEndpoint) token(tenant string, browser pgtype.UUID, client, redirect, state string) string {
	// The form carries the state only with an address, so the token binds it only then.
	if redirect == "" {
		state = ""
	}
	return e.csrf.Token(tenant, bound(browser, clientOf(client, redirect), redirect, state))
}

// clientOf is the client id that the form carries: only with an address.
func clientOf(client, redirect string) string {
	if redirect == "" {
		return ""
	}
	return client
}

// bound is what the token of the form is bound to. An empty sign-in is a browser
// that has none: the token then protects nothing, as there is nothing to end.
func bound(browser pgtype.UUID, client, redirect, state string) string {
	id := ""
	if browser.Valid {
		id = directory.UUIDString(browser)
	}
	return "logout\x00" + id + "\x00" + client + "\x00" + redirect + "\x00" + state
}

// finishLogout sends the browser back to the application, or says that the user
// is signed out. The address was matched against the registered ones.
func finishLogout(w http.ResponseWriter, r *http.Request, redirect, state string) {
	if redirect == "" {
		signedOutPage.Render(w, http.StatusOK, "Signed out", nil)
		return
	}
	// The location is the registered address, then the state: a value of the
	// request never comes first.
	query := ""
	if state != "" {
		sep := "?"
		if strings.Contains(redirect, "?") {
			sep = "&"
		}
		query = sep + url.Values{"state": {state}}.Encode()
	}
	page.Headers(w)
	w.Header().Set("Location", redirect+query)
	w.WriteHeader(redirectStatus(r))
}

func badLogout(w http.ResponseWriter, problem string) {
	page.Error(w, http.StatusBadRequest, logoutTitle, "The request is not valid: "+problem+". Go back to the application and start again.")
}

func (e *LogoutEndpoint) fail(w http.ResponseWriter, message, tenant string, err error) {
	e.o.Logger.Error(message, "tenant", logsafe.Clean(tenant), "error", err.Error())
	page.Error(w, http.StatusInternalServerError, "Something went wrong", "Try again in a moment.")
}
