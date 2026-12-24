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
<h2>Sessions</h2>
<form method="post" action="account">
<input type="hidden" name="csrf" value="{{.CSRF}}">
<label for="session_password">Current password</label>
<input id="session_password" name="password" type="password" autocomplete="current-password" required>
<ul>
{{range .Sessions}}<li>{{.Name}}, last used {{.Used}}{{if .Current}}. This browser.{{else}} <button type="submit" class="secondary" name="end" value="{{.ID}}">Sign out</button>{{end}}</li>
{{end}}</ul>
{{if .Others}}<button type="submit" class="secondary" name="action" value="others">Sign out everywhere else</button>
{{end}}</form>{{end}}`)

type homeSession struct {
	ID, Name, Used string
	Current        bool
}

type homeView struct {
	CSRF, Message, Error string
	Factor, Others       bool
	Sessions             []homeSession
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
	a.home(w, r, http.StatusOK, tenant, s, user.ID, "", "")
}

func (a *Account) home(w http.ResponseWriter, r *http.Request, status int, tenant string, s sso.Session, user pgtype.UUID, message, problem string) {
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
func (a *Account) SubmitHome(w http.ResponseWriter, r *http.Request, tenant, _ string) {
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
