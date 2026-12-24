package login

import (
	"errors"
	"net/http"
	"strconv"
	"time"

	"github.com/jackc/pgx/v5/pgtype"

	"github.com/tugrahq/tugra/internal/audit"
	"github.com/tugrahq/tugra/internal/directory"
	"github.com/tugrahq/tugra/internal/page"
	"github.com/tugrahq/tugra/internal/ratelimit"
	"github.com/tugrahq/tugra/internal/sso"
	"github.com/tugrahq/tugra/internal/totp"
)

// HomePath is the built-in account page of a tenant, below its issuer: the
// password, the sessions and the second factor of the user who is signed in.
// Applications can send their users here.
const HomePath = "/account"

// maxListed is how many sessions the page shows.
const maxListed = 100

var homePage = page.MustParse(`{{define "content"}}<h1>Your account</h1>
{{if .Message}}<p role="status" id="status">{{.Message}}</p>
{{end}}{{if .Error}}<p class="alert" id="error" role="alert">{{.Error}}</p>
{{end}}<h2>Password</h2>
<form method="post" action="account">
<input type="hidden" name="csrf" value="{{.CSRF}}">
<input type="hidden" name="action" value="password">
<label for="password">Current password</label>
<input id="password" name="password" type="password" autocomplete="current-password" required>
<label for="new_password">New password</label>
<input id="new_password" name="new_password" type="password" autocomplete="new-password" required>
{{if .Factor}}<label for="code">Code of your authenticator app, or a recovery code</label>
<input id="code" name="code" type="text" autocomplete="one-time-code" autocapitalize="none" autocorrect="off" spellcheck="false" pattern="[A-Za-z0-9 \-]*" maxlength="20" required>
{{end}}<button type="submit">Change password</button>
</form>
<p>Changing it signs you out on every other device.</p>
<h2>Two-factor sign-in</h2>
<p>{{if .Factor}}You have a second factor.{{else}}You have no second factor.{{end}} <a href="account/mfa">Manage it</a>.</p>
{{if .Phone}}<h2>Phone number</h2>
<p>Add a phone number and verify it with a code. <a href="account/phone">Manage it</a>.</p>
{{end}}{{if .ShowLinks}}<h2>Linked accounts</h2>
<form method="post" action="account">
<input type="hidden" name="csrf" value="{{.CSRF}}">
{{if .Identities}}<ul>
{{range .Identities}}<li>{{.Label}}{{if .Email}}, {{.Email}}{{end}}, linked {{.Linked}}{{if $.CanChange}} <button type="submit" class="secondary" name="unlink" value="{{.ID}}">Unlink</button>{{end}}</li>
{{end}}</ul>
{{else}}<p>No account at another provider is linked. You can sign in with one after you link it.</p>
{{end}}{{if .CanChange}}{{if .HasPassword}}<label for="link_password">Current password</label>
<input id="link_password" name="password" type="password" autocomplete="current-password" required>
{{end}}{{range .Offer}}<button type="submit" class="secondary" name="link" value="{{.Name}}" formnovalidate>Link {{.Label}}</button>
{{end}}{{else}}<p>To link or unlink an account, sign in again, then open this page.</p>
{{end}}</form>
{{end}}{{if .Tokens.Show}}<h2>Personal access tokens</h2>
{{if .Tokens.New}}<p>This is your new token. It is shown only now, so copy it and keep it somewhere safe. Anyone who has it can act as you, within its scopes.</p>
<p><code id="new-token">{{.Tokens.New}}</code></p>
{{end}}<p>A token lets a script or a tool call the API as you, with at most what you may do now. It is not a password: it cannot sign in.</p>
<form method="post" action="account">
<input type="hidden" name="csrf" value="{{.CSRF}}">
<label for="token_password">Current password</label>
<input id="token_password" name="password" type="password" autocomplete="current-password" required>
{{if .Tokens.List}}<ul>
{{range .Tokens.List}}<li>{{.Name}} ({{.ID}}), {{.Scopes}}, {{.Expires}}, {{.Used}} <button type="submit" class="secondary" name="revoke_token" value="{{.ID}}">Revoke</button></li>
{{end}}</ul>
{{else}}<p>You have no personal access tokens.</p>
{{end}}<h3>Make a token</h3>
<label for="token_name">Name</label>
<input id="token_name" name="token_name" type="text" maxlength="100" autocomplete="off">
<label for="token_days">Valid for (days, at most {{.Tokens.MaxDays}}; {{.Tokens.DefaultDays}} if empty)</label>
<input id="token_days" name="token_days" type="number" min="1" max="{{.Tokens.MaxDays}}" inputmode="numeric">
{{if .Tokens.CanNever}}<label><input type="checkbox" name="token_never" value="1"> Never expires</label>
{{end}}<fieldset><legend>Scopes</legend>
{{range .Tokens.Choices}}<label><input type="checkbox" name="token_scope" value="{{.}}"> {{.}}</label>
{{end}}</fieldset>
<button type="submit" name="action" value="token_create">Make token</button>
</form>
{{end}}{{if .ShowPasskeys}}<h2>Passkeys</h2>
<form method="post" action="account">
<input type="hidden" name="csrf" value="{{.CSRF}}">
{{if .Passkeys}}<ul>
{{range .Passkeys}}<li>{{.Name}}, added {{.Added}}{{if .Used}}, last used {{.Used}}{{else}}, never used{{end}}{{if .Synced}}, synced{{end}}{{if .Cloned}}. It may have been copied.{{end}}{{if $.CanChange}} <button type="submit" class="secondary" name="remove_passkey" value="{{.ID}}">Remove</button>{{end}}</li>
{{end}}</ul>
{{else}}<p>You have no passkey.</p>
{{end}}{{if not .CanChange}}<p>To add or remove a passkey, sign in again, then open this page.</p>
{{else if .PasskeyRoom}}{{if .HasPassword}}<label for="passkey_password">Current password</label>
<input id="passkey_password" name="password" type="password" autocomplete="current-password" required>
{{end}}<label for="passkey_name">Name of the new passkey</label>
<input id="passkey_name" name="passkey_name" type="text" maxlength="60" autocomplete="off" placeholder="Laptop">
<button type="submit" class="secondary" name="add_passkey" value="1">Add a passkey</button>
{{else}}<p>You have the most passkeys that are allowed. Remove one to add another.</p>
{{end}}</form>
{{end}}<h2>Sessions</h2>
<form method="post" action="account">
<input type="hidden" name="csrf" value="{{.CSRF}}">
<label for="session_password">Current password</label>
<input id="session_password" name="password" type="password" autocomplete="current-password" required>
<ul>
{{range .Sessions}}<li>{{.Name}}, last used {{.Used}}{{if .Current}}. This browser.{{else}} <button type="submit" class="secondary" name="end" value="{{.ID}}">Sign out</button>{{end}}</li>
{{end}}</ul>
{{if .Others}}<button type="submit" class="secondary" name="action" value="others">Sign out everywhere else</button>
{{end}}</form>{{end}}`)

type homePasskey struct {
	ID, Name, Added, Used string
	Synced, Cloned        bool
}

type homeIdentity struct{ ID, Label, Email, Linked string }

type homeProvider struct{ Name, Label string }

type homeSession struct {
	ID, Name, Used string
	Current        bool
}

type homeView struct {
	CSRF, Message, Error string
	Factor, Others       bool
	// Phone says that the page links to the page of the phone number.
	Phone    bool
	Sessions []homeSession
	// ShowLinks, Identities and Offer are the linked accounts: what the user
	// has, and the providers that they can still link. CanChange says that the
	// user may change them now (see reauthenticate).
	ShowLinks, CanChange, HasPassword bool
	Identities                        []homeIdentity
	Offer                             []homeProvider
	// Tokens is the part for personal access tokens.
	Tokens tokensView
	// ShowPasskeys says that the site has passkeys; PasskeyRoom, that the user
	// may add one more.
	ShowPasskeys, PasskeyRoom bool
	Passkeys                  []homePasskey
}

// RecentAuth is how recent the sign-in of a user without a password must be to
// link or unlink an account. A user with a password types it instead.
const RecentAuth = 10 * time.Minute

// linkResults are the fixed texts for the result of a link, which the flow of
// the provider reports in the query of the page. Nothing of the query is shown.
var linkResults = map[string]struct{ message, problem string }{
	"linked":  {message: "The account is linked. You can sign in with it now."},
	"already": {problem: "That account is linked already."},
	"taken":   {problem: "That account at the provider is linked to another user here."},
	"session": {problem: "Your session changed while you were at the provider. Try again."},
	"failed":  {problem: "The account could not be linked. Try again."},
}

// enabled answers with a not-found page if the tenant switched the page off.
func (a *Account) enabled(w http.ResponseWriter, r *http.Request, tenant string) bool {
	on, err := directory.AccountPageEnabled(r.Context(), a.o.Pool, tenant)
	if err != nil {
		a.serverError(w, "cannot read the account page setting", tenant, err)
		return false
	}
	if !on {
		page.Error(w, http.StatusNotFound, "Not found", "This site has no account page.")
	}
	return on
}

// ShowHome serves GET of the account page.
func (a *Account) ShowHome(w http.ResponseWriter, r *http.Request, tenant, _ string) {
	if !a.enabled(w, r, tenant) {
		return
	}
	s, user, ok := a.signedIn(w, r, tenant)
	if !ok {
		return
	}
	message, problem := linkResults[r.URL.Query().Get("link")].message, linkResults[r.URL.Query().Get("link")].problem
	a.home(w, r, http.StatusOK, tenant, s, user.ID, message, problem)
}

func (a *Account) home(w http.ResponseWriter, r *http.Request, status int, tenant string, s sso.Session, user pgtype.UUID, message, problem string) {
	a.homeToken(w, r, status, tenant, s, user, message, problem, "")
}

// homeToken is home for a page that also shows a new personal access token,
// once.
func (a *Account) homeToken(w http.ResponseWriter, r *http.Request, status int, tenant string, s sso.Session, user pgtype.UUID, message, problem, newToken string) {
	factor, err := a.o.Factors.Confirmed(r.Context(), tenant, user)
	var list []directory.UserSession
	if err == nil {
		list, err = directory.ListSessions(r.Context(), a.o.Pool, tenant, user, pgtype.UUID{Valid: true}, maxListed)
	}
	if err != nil {
		a.serverError(w, "cannot read the account", tenant, err)
		return
	}
	v := homeView{CSRF: a.csrf.Token(tenant, bondOf(s)), Message: message, Error: problem, Factor: factor}
	v.Phone = a.o.PhoneOffered != nil && tenant != directory.SystemTenant && a.o.PhoneOffered(r.Context())
	if err := a.links(r.Context(), tenant, s, user, &v); err != nil {
		a.serverError(w, "cannot read the linked accounts", tenant, err)
		return
	}
	if err := a.tokens(r.Context(), tenant, user, newToken, &v); err != nil {
		a.serverError(w, "cannot read the personal access tokens", tenant, err)
		return
	}
	if err := a.passkeys(r.Context(), tenant, user, &v); err != nil {
		a.serverError(w, "cannot read the passkeys", tenant, err)
		return
	}
	for _, u := range list {
		row := homeSession{ID: directory.UUIDString(u.ID), Used: u.LastUsedAt.UTC().Format(time.DateTime) + " UTC"}
		if u.Kind == directory.SessionSSO {
			row.Name, row.Current = "Browser", u.ID == s.ID
			if row.Current {
				row.Name = "This browser"
			}
		} else {
			row.Name = "Application " + u.ClientID
		}
		v.Others = v.Others || !row.Current
		v.Sessions = append(v.Sessions, row)
	}
	homePage.Render(w, status, "Your account", v)
}

// SubmitHome serves POST of the account page: a new password, ending one
// session and ending all others. Each needs the password again, besides the
// session of the browser.
func (a *Account) SubmitHome(w http.ResponseWriter, r *http.Request, tenant, issuerURL string) {
	if !a.enabled(w, r, tenant) {
		return
	}
	if !page.SameOrigin(r, a.o.PublicURL) {
		page.Error(w, http.StatusForbidden, "Cannot change the account", "The form did not come from this site. Open the page again.")
		return
	}
	values, ok := readForm(w, r)
	if !ok {
		return
	}
	s, user, ok := a.signedIn(w, r, tenant)
	if !ok {
		return
	}
	if !a.csrf.Valid(tenant, bondOf(s), values.Get("csrf")) {
		page.Error(w, http.StatusForbidden, "Cannot change the account", "The form has expired. Open the page again.")
		return
	}
	switch {
	case values.Has("end"):
		a.endOne(w, r, tenant, s, user, values.Get("end"), values.Get("password"))
	case values.Has("revoke_token"):
		a.revokeToken(w, r, tenant, s, user, values.Get("revoke_token"), values.Get("password"))
	case values.Get("action") == "token_create":
		a.createToken(w, r, tenant, s, user, values)
	case values.Has("add_passkey"):
		a.addPasskey(w, r, tenant, s, user, values.Get("passkey_name"), values.Get("password"))
	case values.Has("finish_passkey"):
		a.finishPasskey(w, r, tenant, s, user, values.Get("ceremony"), values.Get("passkey_name"), values.Get("response"))
	case values.Has("remove_passkey"):
		a.removePasskey(w, r, tenant, s, user, values.Get("remove_passkey"), values.Get("password"))
	case values.Has("unlink"):
		a.unlink(w, r, tenant, s, user, values.Get("unlink"), values.Get("password"))
	case values.Has("link"):
		a.link(w, r, tenant, issuerURL, s, user, values.Get("link"), values.Get("password"))
	case values.Get("action") == "others":
		a.endOthers(w, r, tenant, s, user, values.Get("password"))
	case values.Get("action") == "password":
		a.changePassword(w, r, tenant, s, user, values.Get("password"), values.Get("new_password"), values.Get("code"))
	default:
		page.Error(w, http.StatusBadRequest, "Cannot change the account", "The form is not valid.")
	}
}

// fail shows the page again with a problem.
func (a *Account) fail(w http.ResponseWriter, r *http.Request, status int, tenant string, s sso.Session, user directory.User, problem string) {
	a.home(w, r, status, tenant, s, user.ID, "", problem)
}

func (a *Account) changePassword(w http.ResponseWriter, r *http.Request, tenant string, s sso.Session, user directory.User, secret, next, code string) {
	const action = "user.password_change"
	show := func(status int, problem string) { a.fail(w, r, status, tenant, s, user, problem) }
	if !a.verify(w, r, tenant, action, user, secret, show) {
		return
	}
	confirmed, err := a.o.Factors.Confirmed(r.Context(), tenant, user.ID)
	if err != nil {
		a.serverError(w, "cannot read the second factor", tenant, err)
		return
	}
	if confirmed {
		var limited *ratelimit.LimitedError
		switch err := a.o.Factors.Verify(r.Context(), tenant, user.ID, code); {
		case code == "":
			a.record(r, tenant, action, audit.Failure, user, "mfa_required")
			show(http.StatusUnauthorized, "Type a code of your authenticator app.")
			return
		case err == nil, errors.Is(err, totp.ErrNoFactor): // removed meanwhile
		case errors.As(err, &limited):
			w.Header().Set("Retry-After", strconv.Itoa(limited.Seconds()))
			a.record(r, tenant, action, audit.Failure, user, "rate_limited")
			show(http.StatusTooManyRequests, "Too many attempts. Wait a while and try again.")
			return
		case errors.Is(err, totp.ErrInvalidCode):
			a.record(r, tenant, action, audit.Failure, user, "invalid_code")
			show(http.StatusUnauthorized, "The code is not right.")
			return
		default:
			a.serverError(w, "cannot check a code", tenant, err)
			return
		}
	}
	switch err := directory.ChangePassword(r.Context(), a.o.Pool, tenant, user.ID, next, s.ID); {
	case errors.Is(err, directory.ErrInvalid):
		a.record(r, tenant, action, audit.Failure, user, "invalid_request")
		show(http.StatusBadRequest, "The new password is not allowed: "+err.Error())
	case err != nil:
		a.serverError(w, "cannot change the password", tenant, err)
	default:
		a.record(r, tenant, action, audit.Success, user, "")
		a.home(w, r, http.StatusOK, tenant, s, user.ID, "Your password is changed. Every other session is signed out.", "")
	}
}

func (a *Account) endOne(w http.ResponseWriter, r *http.Request, tenant string, s sso.Session, user directory.User, raw, secret string) {
	show := func(status int, problem string) { a.fail(w, r, status, tenant, s, user, problem) }
	if !a.verify(w, r, tenant, "session.end", user, secret, show) {
		return
	}
	var id pgtype.UUID
	if err := id.Scan(raw); err != nil || id == s.ID {
		show(http.StatusNotFound, "That session cannot be signed out here.")
		return
	}
	if _, err := directory.EndUserSession(r.Context(), a.o.Pool, tenant, user.ID, id); errors.Is(err, directory.ErrNotFound) {
		show(http.StatusNotFound, "That session cannot be signed out here.")
		return
	} else if err != nil {
		a.serverError(w, "cannot end a session", tenant, err)
		return
	}
	a.recordEnd(r, tenant, user, audit.Target{Type: "session", ID: directory.UUIDString(id)})
	a.home(w, r, http.StatusOK, tenant, s, user.ID, "The session is signed out.", "")
}

func (a *Account) endOthers(w http.ResponseWriter, r *http.Request, tenant string, s sso.Session, user directory.User, secret string) {
	show := func(status int, problem string) { a.fail(w, r, status, tenant, s, user, problem) }
	if !a.verify(w, r, tenant, "session.end", user, secret, show) {
		return
	}
	if err := directory.EndOtherSessions(r.Context(), a.o.Pool, tenant, user.ID, s.ID); err != nil {
		a.serverError(w, "cannot end the sessions", tenant, err)
		return
	}
	a.recordEnd(r, tenant, user, audit.Target{Type: "user", ID: user.Subject()})
	a.home(w, r, http.StatusOK, tenant, s, user.ID, "You are signed out everywhere else.", "")
}

func (a *Account) recordEnd(r *http.Request, tenant string, user directory.User, target audit.Target) {
	a.o.Audit.Record(r.Context(), audit.Event{
		Tenant: tenant, Action: "session.end", Outcome: audit.Success,
		Actor: audit.Actor{Type: audit.User, ID: user.Subject(), Realm: tenant}, Target: target,
		Details: map[string]any{"via": "account"},
	})
}
