package login

import (
	"errors"
	"net/http"
	"slices"
	"strconv"
	"time"

	"github.com/tugrahq/tugra/internal/i18n"

	"github.com/jackc/pgx/v5/pgtype"

	"github.com/tugrahq/tugra/internal/audit"
	"github.com/tugrahq/tugra/internal/directory"
	"github.com/tugrahq/tugra/internal/page"
	"github.com/tugrahq/tugra/internal/ratelimit"
	"github.com/tugrahq/tugra/internal/signin"
	"github.com/tugrahq/tugra/internal/sso"
	"github.com/tugrahq/tugra/internal/totp"
)

// HomePath is the built-in account page of a tenant, below its issuer: the
// password, the sessions and the second factor of the user who is signed in.
// Applications can send their users here.
const HomePath = "/account"

// maxListed is how many sessions the page shows.
const maxListed = 100

var homePage = page.MustParse(`{{define "content"}}<h1>{{t "account.title"}}</h1>
{{if .Message}}<p role="status" id="status">{{t .Message}}</p>
{{end}}{{if .Error}}<p class="alert" id="error" role="alert">{{t .Error}}</p>
{{end}}<h2>{{t "common.password"}}</h2>
<form method="post" action="account">
<input type="hidden" name="csrf" value="{{.CSRF}}">
<input type="hidden" name="action" value="password">
<label for="password">{{t "account.current_password"}}</label>
<input id="password" name="password" type="password" autocomplete="current-password" required>
<label for="new_password">{{t "account.new_password"}}</label>
<input id="new_password" name="new_password" type="password" autocomplete="new-password" required>
{{if .Factor}}<label for="code">{{t "account.code_or_recovery"}}</label>
<input id="code" name="code" type="text" autocomplete="one-time-code" autocapitalize="none" autocorrect="off" spellcheck="false" pattern="[A-Za-z0-9 \-]*" maxlength="20" required>
{{end}}<button type="submit">{{t "account.change_password"}}</button>
</form>
<p>{{t "account.change_signs_out"}}</p>
<h2>{{t "account.two_factor"}}</h2>
<p>{{if .Factor}}{{t "account.have_factor"}}{{else}}{{t "account.no_factor"}}{{end}} <a href="account/mfa">{{t "account.manage"}}</a>{{t "punct.stop"}}</p>
{{if .Phone}}<h2>{{t "phone.title"}}</h2>
<p>{{t "account.phone_intro"}} <a href="account/phone">{{t "account.manage"}}</a>{{t "punct.stop"}}</p>
{{end}}{{if .ShowLinks}}<h2>{{t "account.linked_accounts"}}</h2>
<form method="post" action="account">
<input type="hidden" name="csrf" value="{{.CSRF}}">
{{if .Identities}}<ul>
{{range .Identities}}<li>{{.Label}}{{if .Email}}{{t "punct.comma"}}{{.Email}}{{end}}{{t "punct.comma"}}{{t "account.linked_on" "date" .Linked}}{{if $.CanChange}} <button type="submit" class="secondary" name="unlink" value="{{.ID}}">{{t "account.unlink"}}</button>{{end}}</li>
{{end}}</ul>
{{else}}<p>{{t "account.no_links"}}</p>
{{end}}{{if .CanChange}}{{if .HasPassword}}<label for="link_password">{{t "account.current_password"}}</label>
<input id="link_password" name="password" type="password" autocomplete="current-password" required>
{{end}}{{range .Offer}}<button type="submit" class="secondary" name="link" value="{{.Name}}" formnovalidate>{{t "account.link" "provider" .Label}}</button>
{{end}}{{else}}<p>{{t "account.sign_in_to_link"}}</p>
{{end}}</form>
{{end}}{{if .Apps}}<h2>{{t "account.apps"}}</h2>
<p>{{t "account.apps_intro"}}</p>
<form method="post" action="account">
<input type="hidden" name="csrf" value="{{.CSRF}}">
<ul>
{{range .Apps}}<li>{{.Name}} ({{range $i, $s := .Scopes}}{{if $i}}{{t "punct.comma"}}{{end}}{{t $s}}{{end}}){{if $.CanChange}} <button type="submit" class="secondary" name="revoke_consent" value="{{.ID}}">{{t "account.remove_access"}}</button>{{end}}</li>
{{end}}</ul>
{{if not .CanChange}}<p>{{t "account.reauth_apps"}}</p>
{{else if .HasPassword}}<label for="consent_password">{{t "account.current_password"}}</label>
<input id="consent_password" name="password" type="password" autocomplete="current-password" required>
{{end}}</form>
{{end}}{{if .Tokens.Show}}<h2>{{t "tokens.title"}}</h2>
{{if .Tokens.New}}<p>{{t "tokens.new"}}</p>
<p><code id="new-token">{{.Tokens.New}}</code></p>
{{end}}<p>{{t "tokens.intro"}}</p>
<form method="post" action="account">
<input type="hidden" name="csrf" value="{{.CSRF}}">
<label for="token_password">{{t "account.current_password"}}</label>
<input id="token_password" name="password" type="password" autocomplete="current-password" required>
{{if .Tokens.List}}<ul>
{{range .Tokens.List}}<li>{{.Name}} ({{.ID}}){{t "punct.comma"}}{{.Scopes}}{{t "punct.comma"}}{{t .Expires}}{{t "punct.comma"}}{{t .Used}} <button type="submit" class="secondary" name="revoke_token" value="{{.ID}}">{{t "tokens.revoke"}}</button></li>
{{end}}</ul>
{{else}}<p>{{t "tokens.none"}}</p>
{{end}}<h3>{{t "tokens.make_title"}}</h3>
<label for="token_name">{{t "tokens.name"}}</label>
<input id="token_name" name="token_name" type="text" maxlength="100" autocomplete="off">
<label for="token_days">{{t "tokens.valid_days" "max" .Tokens.MaxDays "default" .Tokens.DefaultDays}}</label>
<input id="token_days" name="token_days" type="number" min="1" max="{{.Tokens.MaxDays}}" inputmode="numeric">
{{if .Tokens.CanNever}}<label><input type="checkbox" name="token_never" value="1"> {{t "tokens.never"}}</label>
{{end}}<fieldset><legend>{{t "tokens.scopes"}}</legend>
{{range .Tokens.Choices}}<label><input type="checkbox" name="token_scope" value="{{.}}"> {{.}}</label>
{{end}}</fieldset>
<button type="submit" name="action" value="token_create">{{t "tokens.make"}}</button>
</form>
{{end}}{{if .ShowPasskeys}}<h2>{{t "passkey.list_title"}}</h2>
<form method="post" action="account">
<input type="hidden" name="csrf" value="{{.CSRF}}">
{{if .Passkeys}}<ul>
{{range .Passkeys}}<li>{{.Name}}{{t "punct.comma"}}{{t "passkey.added_on" "date" .Added}}{{if .Used}}{{t "punct.comma"}}{{t "common.last_used" "date" .Used}}{{else}}{{t "punct.comma"}}{{t "common.never_used"}}{{end}}{{if .Synced}}{{t "punct.comma"}}{{t "passkey.synced"}}{{end}}{{if .Cloned}}{{t "punct.period"}}{{t "passkey.cloned"}}{{end}}{{if $.CanChange}} <button type="submit" class="secondary" name="remove_passkey" value="{{.ID}}">{{t "common.remove"}}</button>{{end}}</li>
{{end}}</ul>
{{else}}<p>{{t "passkey.none"}}</p>
{{end}}{{if not .CanChange}}<p>{{t "passkey.sign_in_to_change"}}</p>
{{else if .PasskeyRoom}}{{if .HasPassword}}<label for="passkey_password">{{t "account.current_password"}}</label>
<input id="passkey_password" name="password" type="password" autocomplete="current-password" required>
{{end}}<label for="passkey_name">{{t "passkey.new_name"}}</label>
<input id="passkey_name" name="passkey_name" type="text" maxlength="60" autocomplete="off" placeholder="{{t "passkey.name_example"}}">
<button type="submit" class="secondary" name="add_passkey" value="1">{{t "passkey.add_title"}}</button>
{{else}}<p>{{t "passkey.limit"}}</p>
{{end}}</form>
{{end}}<h2>{{t "account.sessions"}}</h2>
<form method="post" action="account">
<input type="hidden" name="csrf" value="{{.CSRF}}">
<label for="session_password">{{t "account.current_password"}}</label>
<input id="session_password" name="password" type="password" autocomplete="current-password" required>
<ul>
{{range .Sessions}}<li>{{t .Name}}{{t "punct.comma"}}{{t "common.last_used" "date" .Used}}{{if .Current}}{{t "punct.period"}}{{t "account.this_browser"}}{{t "punct.stop"}}{{else}} <button type="submit" class="secondary" name="end" value="{{.ID}}">{{t "account.sign_out"}}</button>{{end}}</li>
{{end}}</ul>
{{if .Others}}<button type="submit" class="secondary" name="action" value="others">{{t "account.sign_out_others"}}</button>
{{end}}</form>{{end}}`)

type homePasskey struct {
	ID, Name, Added, Used string
	Synced, Cloned        bool
}

type homeIdentity struct{ ID, Label, Email, Linked string }

type homeProvider struct{ Name, Label string }

type homeSession struct {
	ID      string
	Name    i18n.Msg
	Used    string
	Current bool
}

type homeView struct {
	CSRF           string
	Message, Error i18n.Msg
	Factor, Others bool
	// Phone says that the page links to the page of the phone number.
	Phone    bool
	Sessions []homeSession
	// ShowLinks, Identities and Offer are the linked accounts: what the user
	// has, and the providers that they can still link. CanChange says that the
	// user may change them now (see reauthenticate).
	ShowLinks, CanChange, HasPassword bool
	Identities                        []homeIdentity
	Offer                             []homeProvider
	// Apps are the applications that the user consented to.
	Apps []homeApp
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
var linkResults = map[string]struct{ message, problem i18n.Msg }{
	"linked":  {message: i18n.M("links.linked")},
	"already": {problem: i18n.M("links.already")},
	"taken":   {problem: i18n.M("links.taken")},
	"session": {problem: i18n.M("links.session")},
	"failed":  {problem: i18n.M("links.failed")},
}

// enabled answers with a not-found page if the tenant switched the page off.
func (a *Account) enabled(w http.ResponseWriter, r *http.Request, tenant string) bool {
	on, err := directory.AccountPageEnabled(r.Context(), a.o.Pool, tenant)
	if err != nil {
		a.serverError(w, "cannot read the account page setting", tenant, err)
		return false
	}
	if !on {
		page.Error(w, http.StatusNotFound, i18n.M("common.not_found"), i18n.M("account.no_page"))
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

func (a *Account) home(w http.ResponseWriter, r *http.Request, status int, tenant string, s sso.Session, user pgtype.UUID, message, problem i18n.Msg) {
	a.homeToken(w, r, status, tenant, s, user, message, problem, "")
}

// homeToken is home for a page that also shows a new personal access token,
// once.
func (a *Account) homeToken(w http.ResponseWriter, r *http.Request, status int, tenant string, s sso.Session, user pgtype.UUID, message, problem i18n.Msg, newToken string) {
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
	if err := a.apps(r.Context(), tenant, user, &v); err != nil {
		a.serverError(w, "cannot read the consents", tenant, err)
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
			row.Name, row.Current = i18n.M("account.browser"), u.ID == s.ID
			if row.Current {
				row.Name = i18n.M("account.this_browser")
			}
		} else {
			row.Name = i18n.M("account.application", "client", u.ClientID)
		}
		v.Others = v.Others || !row.Current
		v.Sessions = append(v.Sessions, row)
	}
	homePage.Render(w, status, i18n.M("account.title"), v)
}

// SubmitHome serves POST of the account page: a new password, ending one
// session and ending all others. Each needs the password again, besides the
// session of the browser.
func (a *Account) SubmitHome(w http.ResponseWriter, r *http.Request, tenant, issuerURL string) {
	if !a.enabled(w, r, tenant) {
		return
	}
	if !page.SameOrigin(r, a.o.PublicURL) {
		page.Error(w, http.StatusForbidden, i18n.M("account.cannot_change"), i18n.M("common.cross_site_page"))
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
		page.Error(w, http.StatusForbidden, i18n.M("account.cannot_change"), i18n.M("common.form_expired_page"))
		return
	}
	switch {
	case values.Has("end"):
		a.endOne(w, r, tenant, s, user, values.Get("end"), values.Get("password"))
	case values.Has("revoke_consent"):
		a.revokeConsent(w, r, tenant, s, user, values.Get("revoke_consent"), values.Get("password"))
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
		page.Error(w, http.StatusBadRequest, i18n.M("account.cannot_change"), i18n.M("common.form_invalid"))
	}
}

// fail shows the page again with a problem.
func (a *Account) fail(w http.ResponseWriter, r *http.Request, status int, tenant string, s sso.Session, user directory.User, problem i18n.Msg) {
	a.home(w, r, status, tenant, s, user.ID, nil, problem)
}

func (a *Account) changePassword(w http.ResponseWriter, r *http.Request, tenant string, s sso.Session, user directory.User, secret, next, code string) {
	const action = "user.password_change"
	show := func(status int, problem i18n.Msg) { a.fail(w, r, status, tenant, s, user, problem) }
	if !a.verify(w, r, tenant, action, user, secret, show) {
		return
	}
	step, err := signin.NextStep(r.Context(), a.o.Pool, a.o.Factors, a.o.Passkeys, tenant, user.ID)
	if err != nil {
		a.serverError(w, "cannot read the second factor", tenant, err)
		return
	}
	switch {
	case step.Code:
		var limited *ratelimit.LimitedError
		switch err := a.o.Factors.Verify(r.Context(), tenant, user.ID, code); {
		case code == "":
			a.record(r, tenant, action, audit.Failure, user, "mfa_required")
			show(http.StatusUnauthorized, i18n.M("account.type_code"))
			return
		case err == nil, errors.Is(err, totp.ErrNoFactor): // removed meanwhile
		case errors.As(err, &limited):
			w.Header().Set("Retry-After", strconv.Itoa(limited.Seconds()))
			a.record(r, tenant, action, audit.Failure, user, "rate_limited")
			show(http.StatusTooManyRequests, i18n.M("common.throttled"))
			return
		case errors.Is(err, totp.ErrInvalidCode):
			a.record(r, tenant, action, audit.Failure, user, "invalid_code")
			show(http.StatusUnauthorized, i18n.M("common.code_wrong"))
			return
		default:
			a.serverError(w, "cannot check a code", tenant, err)
			return
		}
	case step.Passkey:
		// The form cannot run a passkey ceremony, so the second step of the
		// sign-in of this browser stands for it, and only while it is recent.
		if s.Age > RecentAuth || !slices.Contains(s.AMR, "mfa") {
			a.record(r, tenant, action, audit.Failure, user, "mfa_required")
			show(http.StatusUnauthorized, i18n.M("account.reauth_password"))
			return
		}
	case step.Enrol:
		a.record(r, tenant, action, audit.Failure, user, "mfa_enrollment_required")
		show(http.StatusUnauthorized, i18n.M("account.factor_first"))
		return
	}
	switch err := directory.ChangeOwnPassword(r.Context(), a.o.Pool, tenant, user, next, s.ID); {
	case errors.Is(err, directory.ErrBadLogin): // the password changed meanwhile
		a.record(r, tenant, action, audit.Failure, user, "invalid_credentials")
		show(http.StatusUnauthorized, i18n.M("account.password_wrong"))
	case errors.Is(err, directory.ErrInvalid):
		a.record(r, tenant, action, audit.Failure, user, "invalid_request")
		show(http.StatusBadRequest, i18n.M("account.password_not_allowed", "reason", directory.Explanation(err)))
	case err != nil:
		a.serverError(w, "cannot change the password", tenant, err)
	default:
		a.record(r, tenant, action, audit.Success, user, "")
		a.home(w, r, http.StatusOK, tenant, s, user.ID, i18n.M("account.password_changed"), nil)
	}
}

func (a *Account) endOne(w http.ResponseWriter, r *http.Request, tenant string, s sso.Session, user directory.User, raw, secret string) {
	show := func(status int, problem i18n.Msg) { a.fail(w, r, status, tenant, s, user, problem) }
	if !a.verify(w, r, tenant, "session.end", user, secret, show) {
		return
	}
	var id pgtype.UUID
	if err := id.Scan(raw); err != nil || id == s.ID {
		show(http.StatusNotFound, i18n.M("account.cannot_end"))
		return
	}
	if _, err := directory.EndUserSession(r.Context(), a.o.Pool, tenant, user.ID, id); errors.Is(err, directory.ErrNotFound) {
		show(http.StatusNotFound, i18n.M("account.cannot_end"))
		return
	} else if err != nil {
		a.serverError(w, "cannot end a session", tenant, err)
		return
	}
	a.recordEnd(r, tenant, user, audit.Target{Type: "session", ID: directory.UUIDString(id)})
	a.home(w, r, http.StatusOK, tenant, s, user.ID, i18n.M("account.session_ended"), nil)
}

func (a *Account) endOthers(w http.ResponseWriter, r *http.Request, tenant string, s sso.Session, user directory.User, secret string) {
	show := func(status int, problem i18n.Msg) { a.fail(w, r, status, tenant, s, user, problem) }
	if !a.verify(w, r, tenant, "session.end", user, secret, show) {
		return
	}
	if err := directory.EndOtherSessions(r.Context(), a.o.Pool, tenant, user.ID, s.ID); err != nil {
		a.serverError(w, "cannot end the sessions", tenant, err)
		return
	}
	a.recordEnd(r, tenant, user, audit.Target{Type: "user", ID: user.Subject()})
	a.home(w, r, http.StatusOK, tenant, s, user.ID, i18n.M("account.signed_out_others"), nil)
}

func (a *Account) recordEnd(r *http.Request, tenant string, user directory.User, target audit.Target) {
	a.o.Audit.Record(r.Context(), audit.Event{
		Tenant: tenant, Action: "session.end", Outcome: audit.Success,
		Actor: audit.Actor{Type: audit.User, ID: user.Subject(), Realm: tenant}, Target: target,
		Details: map[string]any{"via": "account"},
	})
}
