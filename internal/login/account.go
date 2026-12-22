package login

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"strconv"

	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/tugrahq/tugra/internal/audit"
	"github.com/tugrahq/tugra/internal/clientip"
	"github.com/tugrahq/tugra/internal/directory"
	"github.com/tugrahq/tugra/internal/logsafe"
	"github.com/tugrahq/tugra/internal/page"
	"github.com/tugrahq/tugra/internal/ratelimit"
	"github.com/tugrahq/tugra/internal/session"
	"github.com/tugrahq/tugra/internal/signin"
	"github.com/tugrahq/tugra/internal/sso"
	"github.com/tugrahq/tugra/internal/totp"
)

// AccountPath is the page where a user who is signed in sets up or removes a
// second factor, below the issuer of a tenant. It has no sign-in of its own: the
// single sign-on session of the browser says who the user is.
const AccountPath = "/account/mfa"

// AccountOptions are what the page of the second factor of a user needs.
type AccountOptions struct {
	Pool          *pgxpool.Pool
	Factors       *totp.Store
	Authenticator *signin.Authenticator
	SSO           *sso.Service
	Audit         *audit.Recorder
	ClientIP      *clientip.Resolver
	// PublicURL is TUGRA_PUBLIC_URL, where forms must come from.
	PublicURL string
	// CSRFKeys sign the tokens of the forms.
	CSRFKeys [][]byte
	Logger   *slog.Logger
}

// Account serves the page of the second factor of a user who is signed in.
type Account struct {
	o    AccountOptions
	csrf page.CSRF
}

// NewAccount returns the page.
func NewAccount(o AccountOptions) *Account {
	return &Account{o: o, csrf: page.NewCSRF(o.CSRFKeys...)}
}

// What the page offers, by what the user has and the policy says.
const (
	stateOff       = "off"       // no factor, and the tenant offers none
	stateNone      = "none"      // no factor, and the user may set one up
	stateEnrolled  = "enrolled"  // a factor, which the user may remove
	stateMandatory = "mandatory" // a factor that the tenant requires
)

var accountPage = page.MustParse(`{{define "content"}}<h1>Second factor</h1>
{{if .Message}}<p role="status" id="status">{{.Message}}</p>
{{end}}{{if .Error}}<p class="alert" id="error" role="alert">{{.Error}}</p>
{{end}}{{if eq .State "off"}}<p>This site does not offer a second factor.</p>
{{else if eq .State "mandatory"}}<p>You have a second factor, and this site requires it. An administrator can reset it if you lose it.</p>
{{else if eq .State "none"}}<p>You have no second factor. Type your password to set one up with an authenticator app.</p>
<form method="post" action="mfa">
<input type="hidden" name="csrf" value="{{.CSRF}}">
<input type="hidden" name="action" value="setup">
<label for="password">Password</label>
<input id="password" name="password" type="password" autocomplete="current-password" required{{if .Error}} aria-describedby="error"{{end}}>
<button type="submit">Set up</button>
</form>
{{else}}<p>You have a second factor. To remove it, type your password and a code of your authenticator app.</p>
<form method="post" action="mfa">
<input type="hidden" name="csrf" value="{{.CSRF}}">
<input type="hidden" name="action" value="remove">
<label for="password">Password</label>
<input id="password" name="password" type="password" autocomplete="current-password" required{{if .Error}} aria-describedby="error"{{end}}>
<label for="code">Code</label>
<input id="code" name="code" type="text" inputmode="numeric" autocomplete="one-time-code" autocapitalize="none" autocorrect="off" spellcheck="false" pattern="[0-9 ]*" required>
<button type="submit">Remove</button>
</form>
{{end}}{{end}}`)

type accountView struct {
	CSRF, State, Message, Error string
}

// signedIn returns the session and the user of the browser, or answers.
func (a *Account) signedIn(w http.ResponseWriter, r *http.Request, tenant string) (sso.Session, directory.User, bool) {
	s, err := a.o.SSO.FromRequest(r.Context(), r, tenant)
	if errors.Is(err, sso.ErrNoSession) {
		page.Error(w, http.StatusUnauthorized, "Sign in first", "Sign in to an application of this site, then open this page again.")
		return s, directory.User{}, false
	}
	var user directory.User
	if err == nil {
		user, err = directory.GetUser(r.Context(), a.o.Pool, tenant, s.UserID)
	}
	if err != nil {
		a.serverError(w, "cannot read the single sign-on session", tenant, err)
		return s, user, false
	}
	return s, user, true
}

// state says what the user can do.
func (a *Account) state(ctx context.Context, tenant string, user pgtype.UUID) (string, error) {
	confirmed, err := a.o.Factors.Confirmed(ctx, tenant, user)
	if err != nil {
		return "", err
	}
	policy, err := directory.GetMFAPolicy(ctx, a.o.Pool, tenant)
	switch {
	case err != nil:
		return "", err
	case confirmed && policy == directory.MFARequired:
		return stateMandatory, nil
	case confirmed:
		return stateEnrolled, nil
	case policy == directory.MFAOff:
		return stateOff, nil
	}
	return stateNone, nil
}

func bondOf(s sso.Session) string { return "account:" + directory.UUIDString(s.ID) }

// Show serves GET: what the user has and what they can do.
func (a *Account) Show(w http.ResponseWriter, r *http.Request, tenant, _ string) {
	s, user, ok := a.signedIn(w, r, tenant)
	if !ok {
		return
	}
	a.view(w, r, http.StatusOK, tenant, s, user.ID, "", "")
}

func (a *Account) view(w http.ResponseWriter, r *http.Request, status int, tenant string, s sso.Session, user pgtype.UUID, message, problem string) {
	state, err := a.state(r.Context(), tenant, user)
	if err != nil {
		a.serverError(w, "cannot read the second factor", tenant, err)
		return
	}
	accountPage.Render(w, status, "Second factor", accountView{CSRF: a.csrf.Token(tenant, bondOf(s)), State: state, Message: message, Error: problem})
}

// Submit serves POST: setting up, confirming and removing a factor. Each needs a
// password, or the code of the new factor, besides the session.
func (a *Account) Submit(w http.ResponseWriter, r *http.Request, tenant, _ string) {
	if !page.SameOrigin(r, a.o.PublicURL) {
		page.Error(w, http.StatusForbidden, "Cannot change the second factor", "The form did not come from this site. Open the page again.")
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
		page.Error(w, http.StatusForbidden, "Cannot change the second factor", "The form has expired. Open the page again.")
		return
	}
	state, err := a.state(r.Context(), tenant, user.ID)
	if err != nil {
		a.serverError(w, "cannot read the second factor", tenant, err)
		return
	}
	switch values.Get("action") {
	case "setup":
		a.setup(w, r, tenant, s, user, state, values.Get("password"))
	case "confirm":
		a.confirm(w, r, tenant, s, user, state, values.Get("code"))
	case "remove":
		a.remove(w, r, tenant, s, user, state, values.Get("password"), values.Get("code"))
	default:
		page.Error(w, http.StatusBadRequest, "Cannot change the second factor", "The form is not valid.")
	}
}

// password checks the password of the user again, whatever the session says. It
// answers and returns false if it is wrong.
func (a *Account) password(w http.ResponseWriter, r *http.Request, tenant, action string, s sso.Session, user directory.User, secret string) bool {
	return a.verify(w, r, tenant, action, user, secret, func(status int, problem string) {
		a.view(w, r, status, tenant, s, user.ID, "", problem)
	})
}

// verify is password for any page: show answers with the page that has the
// problem.
func (a *Account) verify(w http.ResponseWriter, r *http.Request, tenant, action string, user directory.User, secret string, show func(status int, problem string)) bool {
	login := user.Email
	if login == "" {
		login = user.Username
	}
	var checked directory.User
	var err error
	if signin.ValidLogin(login) && signin.ValidPassword(secret) {
		checked, err = a.o.Authenticator.Authenticate(r.Context(), tenant, login, secret, a.o.ClientIP.Addr(r))
	} else {
		err = signin.ErrBadCredentials
	}
	var limited *ratelimit.LimitedError
	switch {
	case err == nil && checked.ID == user.ID:
		return true
	case errors.As(err, &limited):
		w.Header().Set("Retry-After", strconv.Itoa(limited.Seconds()))
		a.record(r, tenant, action, audit.Failure, user, "rate_limited")
		show(http.StatusTooManyRequests, "Too many attempts. Wait a while and try again.")
	case err == nil || errors.Is(err, signin.ErrBadCredentials):
		a.record(r, tenant, action, audit.Failure, user, "invalid_credentials")
		show(http.StatusUnauthorized, "The password is not right.")
	default:
		a.serverError(w, "cannot check the password", tenant, err)
	}
	return false
}

func (a *Account) setup(w http.ResponseWriter, r *http.Request, tenant string, s sso.Session, user directory.User, state, secret string) {
	if state != stateNone {
		a.view(w, r, http.StatusConflict, tenant, s, user.ID, "", "A second factor cannot be set up now.")
		return
	}
	if !a.password(w, r, tenant, "user.mfa_enroll", s, user, secret) {
		return
	}
	a.showNew(w, r, http.StatusOK, tenant, s, user, "")
}

// showNew makes a new secret and shows it.
func (a *Account) showNew(w http.ResponseWriter, r *http.Request, status int, tenant string, s sso.Session, user directory.User, message string) {
	enrolment, err := a.o.Factors.Enroll(r.Context(), tenant, user.ID, signin.Label(r.Context(), a.o.Pool, tenant), signin.Account(user))
	if errors.Is(err, totp.ErrEnrolled) || errors.Is(err, totp.ErrNoUser) {
		a.view(w, r, http.StatusConflict, tenant, s, user.ID, "", "A second factor cannot be set up now.")
		return
	}
	if err != nil {
		a.serverError(w, "cannot start the set-up of a second factor", tenant, err)
		return
	}
	showSetup(w, status, enrolment, message, []field{{"csrf", a.csrf.Token(tenant, bondOf(s))}}, a.o.Logger)
}

func (a *Account) confirm(w http.ResponseWriter, r *http.Request, tenant string, s sso.Session, user directory.User, state, code string) {
	if state != stateNone {
		a.view(w, r, http.StatusConflict, tenant, s, user.ID, "", "A second factor cannot be set up now.")
		return
	}
	var limited *ratelimit.LimitedError
	switch err := a.o.Factors.Confirm(r.Context(), tenant, user.ID, code); {
	case err == nil:
		a.record(r, tenant, "user.mfa_enroll", audit.Success, user, "")
		// The code proved the factor in this session, so it counts as signed in
		// with it: the next request of an application does not ask again.
		if _, err := a.o.SSO.SetAMR(r.Context(), tenant, s.ID, session.PasswordAndTOTP); err != nil {
			a.o.Logger.Error("cannot record the second factor in the session", "tenant", logsafe.Clean(tenant), "error", err.Error())
		}
		a.view(w, r, http.StatusOK, tenant, s, user.ID, "The second factor is on.", "")
	case errors.As(err, &limited):
		w.Header().Set("Retry-After", strconv.Itoa(limited.Seconds()))
		a.record(r, tenant, "user.mfa_enroll", audit.Failure, user, "rate_limited")
		a.view(w, r, http.StatusTooManyRequests, tenant, s, user.ID, "", "Too many attempts. Wait a while and try again.")
	case errors.Is(err, totp.ErrInvalidCode), errors.Is(err, totp.ErrNoFactor):
		if errors.Is(err, totp.ErrInvalidCode) {
			a.record(r, tenant, "user.mfa_enroll", audit.Failure, user, "invalid_code")
		}
		a.showNew(w, r, http.StatusUnauthorized, tenant, s, user, "The code is not right. A new key was made, so scan the new code.")
	case errors.Is(err, totp.ErrEnrolled):
		a.view(w, r, http.StatusOK, tenant, s, user.ID, "", "")
	default:
		a.serverError(w, "cannot confirm the second factor", tenant, err)
	}
}

func (a *Account) remove(w http.ResponseWriter, r *http.Request, tenant string, s sso.Session, user directory.User, state, secret, code string) {
	if state != stateEnrolled {
		a.view(w, r, http.StatusConflict, tenant, s, user.ID, "", "The second factor cannot be removed.")
		return
	}
	if !a.password(w, r, tenant, "user.mfa_remove", s, user, secret) {
		return
	}
	var limited *ratelimit.LimitedError
	switch err := a.o.Factors.Verify(r.Context(), tenant, user.ID, code); {
	case err == nil:
	case errors.As(err, &limited):
		w.Header().Set("Retry-After", strconv.Itoa(limited.Seconds()))
		a.record(r, tenant, "user.mfa_remove", audit.Failure, user, "rate_limited")
		a.view(w, r, http.StatusTooManyRequests, tenant, s, user.ID, "", "Too many attempts. Wait a while and try again.")
		return
	case errors.Is(err, totp.ErrInvalidCode):
		a.record(r, tenant, "user.mfa_remove", audit.Failure, user, "invalid_code")
		a.view(w, r, http.StatusUnauthorized, tenant, s, user.ID, "", "The code is not right.")
		return
	case errors.Is(err, totp.ErrNoFactor): // removed meanwhile
		a.view(w, r, http.StatusOK, tenant, s, user.ID, "", "")
		return
	default:
		a.serverError(w, "cannot check a code", tenant, err)
		return
	}
	if err := a.o.Factors.Remove(r.Context(), tenant, user.ID); err != nil && !errors.Is(err, totp.ErrNoFactor) {
		a.serverError(w, "cannot remove the second factor", tenant, err)
		return
	}
	a.record(r, tenant, "user.mfa_remove", audit.Success, user, "")
	a.view(w, r, http.StatusOK, tenant, s, user.ID, "The second factor is removed.", "")
}

func (a *Account) record(r *http.Request, tenant, action, outcome string, user directory.User, reason string) {
	details := map[string]any{"via": "account"}
	if reason != "" {
		details["reason"] = reason
	}
	a.o.Audit.Record(r.Context(), audit.Event{
		Tenant: tenant, Action: action, Outcome: outcome,
		Actor: audit.Actor{Type: audit.User, ID: user.Subject(), Realm: tenant}, Target: audit.Target{Type: "user", ID: user.Subject()},
		Details: details,
	})
}

func (a *Account) serverError(w http.ResponseWriter, message, tenant string, err error) {
	a.o.Logger.Error(message, "tenant", logsafe.Clean(tenant), "error", err.Error())
	page.Error(w, http.StatusInternalServerError, "Something went wrong", "Try again in a moment.")
}
