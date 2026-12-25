package login

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"slices"
	"strconv"

	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/tugrahq/tugra/internal/audit"
	"github.com/tugrahq/tugra/internal/clientip"
	"github.com/tugrahq/tugra/internal/directory"
	"github.com/tugrahq/tugra/internal/enrolcode"
	"github.com/tugrahq/tugra/internal/logsafe"
	"github.com/tugrahq/tugra/internal/mail"
	"github.com/tugrahq/tugra/internal/page"
	"github.com/tugrahq/tugra/internal/passkey"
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
	// Limiter limits how many personal access tokens a user can make. It may
	// be nil, and then nothing is limited.
	Limiter *ratelimit.Limiter
	// Enrol sends and checks the codes that set up the first factor under the
	// required policy. Without it nobody can set one up there on this page.
	Enrol *enrolcode.Service
	// Links starts the flow that links an account at a provider. Without it the
	// page lists the linked accounts and can unlink them, but offers no link.
	Links IdentityLinks
	// Passkeys lists, makes and removes the passkeys of the user. Without it the
	// page has no passkeys.
	Passkeys *passkey.Store
	// PhoneOffered says whether the installation can send a text message, so
	// that the page links to the page of the phone number. It may be nil.
	PhoneOffered func(ctx context.Context) bool
	// PublicURL is TUGRA_PUBLIC_URL, where forms must come from.
	PublicURL string
	// CSRFKeys sign the tokens of the forms.
	CSRFKeys [][]byte
	Logger   *slog.Logger
}

// IdentityLinks is the social sign-in, as the account page uses it to link an
// account at a provider.
type IdentityLinks interface {
	// Offered returns the providers that the tenant offers.
	Offered(ctx context.Context, tenant string) ([]Button, error)
	// StartLink sends the browser to the provider. It answers the request.
	StartLink(w http.ResponseWriter, r *http.Request, tenant, issuerURL, provider string, user directory.User, session pgtype.UUID)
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
	stateProof     = "proof"     // no factor, and the tenant requires one: a code comes first
	stateEnrolled  = "enrolled"  // a factor, which the user may remove
	stateMandatory = "mandatory" // a factor that the tenant requires
)

var accountPage = page.MustParse(`{{define "content"}}<h1>Second factor</h1>
{{if .Message}}<p role="status" id="status">{{.Message}}</p>
{{end}}{{if .Error}}<p class="alert" id="error" role="alert">{{.Error}}</p>
{{end}}{{if eq .State "off"}}<p>This site does not offer a second factor.</p>
{{else if eq .State "mandatory"}}<p>You have a second factor, and this site requires it. An administrator can reset it if you lose it.</p>
{{else if eq .State "proof"}}<p>This site requires a second factor. To set up the first one, you need a code besides your password.</p>
<form method="post" action="mfa">
<input type="hidden" name="csrf" value="{{.CSRF}}">
<input type="hidden" name="action" value="send">
<p>We can send a code to your email address.</p>
<button type="submit" class="secondary">Send a code by email</button>
</form>
<form method="post" action="mfa">
<input type="hidden" name="csrf" value="{{.CSRF}}">
<input type="hidden" name="action" value="prove">
<label for="enrolment-code">Enrolment code</label>
<input id="enrolment-code" name="enrolment_code" type="text" inputmode="numeric" autocomplete="one-time-code" autocapitalize="none" autocorrect="off" spellcheck="false" pattern="[0-9 \-]*" required{{if .Error}} aria-describedby="error"{{end}}>
<button type="submit">Continue</button>
</form>
<p class="muted">If you cannot get email, ask an administrator for a code.</p>
{{else if eq .State "none"}}<p>You have no second factor. Type your password to set one up with an authenticator app.</p>
<form method="post" action="mfa">
<input type="hidden" name="csrf" value="{{.CSRF}}">
<input type="hidden" name="action" value="setup">
<label for="password">Password</label>
<input id="password" name="password" type="password" autocomplete="current-password" required{{if .Error}} aria-describedby="error"{{end}}>
<button type="submit">Set up</button>
</form>
{{else}}<p>You have a second factor. To remove it, type your password and a code of your authenticator app, or a recovery code.</p>
<form method="post" action="mfa">
<input type="hidden" name="csrf" value="{{.CSRF}}">
<input type="hidden" name="action" value="remove">
<label for="password">Password</label>
<input id="password" name="password" type="password" autocomplete="current-password" required{{if .Error}} aria-describedby="error"{{end}}>
<label for="code">Code</label>
<input id="code" name="code" type="text" autocomplete="one-time-code" autocapitalize="none" autocorrect="off" spellcheck="false" pattern="[A-Za-z0-9 \-]*" maxlength="20" required>
<button type="submit">Remove</button>
</form>
{{end}}{{if or (eq .State "enrolled") (eq .State "mandatory")}}<h2>Recovery codes</h2>
{{if .Codes}}<p>These are your new recovery codes. Each works once, in place of the code of your app. They are shown only now, so keep them somewhere safe, apart from your password. The old codes no longer work.</p>
<ul class="codes">{{range .Codes}}<li>{{.}}</li>
{{end}}</ul>
{{else}}{{if .Low}}<p class="alert" role="alert">{{if eq .Left 0}}You have no recovery codes.{{else}}You have only {{.Left}} recovery {{if eq .Left 1}}code{{else}}codes{{end}} left.{{end}} Make new ones now.</p>
{{else}}<p>You have {{.Left}} recovery codes left. Each works once, in place of the code of your app.</p>
{{end}}<p>New codes void the ones you have. Type your password and a code of your app, or a recovery code.</p>
<form method="post" action="mfa">
<input type="hidden" name="csrf" value="{{.CSRF}}">
<input type="hidden" name="action" value="regenerate">
<label for="regenerate-password">Password</label>
<input id="regenerate-password" name="password" type="password" autocomplete="current-password" required>
<label for="regenerate-code">Code</label>
<input id="regenerate-code" name="code" type="text" autocomplete="one-time-code" autocapitalize="none" autocorrect="off" spellcheck="false" pattern="[A-Za-z0-9 \-]*" maxlength="20" required>
<button type="submit">Make new recovery codes</button>
</form>
{{end}}{{end}}{{end}}`)

type accountView struct {
	CSRF, State, Message, Error string
	// Left is the number of recovery codes, and Low says that the user should
	// make new ones. Codes are new ones, shown once.
	Left  int
	Low   bool
	Codes []string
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
func (a *Account) state(ctx context.Context, tenant string, s sso.Session, user pgtype.UUID) (string, error) {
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
	case policy == directory.MFARequired:
		// The first factor needs a second proof besides the password.
		proved := false
		if a.o.Enrol != nil {
			proved, err = a.o.Enrol.Store.Proved(ctx, tenant, user, bondOf(s))
		}
		if !proved {
			return stateProof, err
		}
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
	a.viewCodes(w, r, status, tenant, s, user, message, problem, nil)
}

// viewCodes is view for a page that also shows new recovery codes, once.
func (a *Account) viewCodes(w http.ResponseWriter, r *http.Request, status int, tenant string, s sso.Session, user pgtype.UUID, message, problem string, codes []string) {
	state, err := a.state(r.Context(), tenant, s, user)
	if err != nil {
		a.serverError(w, "cannot read the second factor", tenant, err)
		return
	}
	v := accountView{CSRF: a.csrf.Token(tenant, bondOf(s)), State: state, Message: message, Error: problem, Codes: codes}
	if state == stateEnrolled || state == stateMandatory {
		if v.Left, err = a.o.Factors.RecoveryCodesLeft(r.Context(), tenant, user); err != nil {
			a.serverError(w, "cannot count the recovery codes", tenant, err)
			return
		}
		v.Low = v.Left <= totp.RecoveryLow
	}
	accountPage.Render(w, status, "Second factor", v)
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
	state, err := a.state(r.Context(), tenant, s, user.ID)
	if err != nil {
		a.serverError(w, "cannot read the second factor", tenant, err)
		return
	}
	switch values.Get("action") {
	case "send":
		a.send(w, r, tenant, s, user, state)
	case "prove":
		a.prove(w, r, tenant, s, user, state, values.Get("enrolment_code"))
	case "setup":
		a.setup(w, r, tenant, s, user, state, values.Get("password"))
	case "confirm":
		a.confirm(w, r, tenant, s, user, state, values.Get("code"))
	case "remove":
		a.remove(w, r, tenant, s, user, state, values.Get("password"), values.Get("code"))
	case "regenerate":
		a.regenerate(w, r, tenant, s, user, state, values.Get("password"), values.Get("code"))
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
	if state == stateProof {
		a.needCode(w, r, tenant, s, user)
		return
	}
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
	if state == stateProof {
		a.needCode(w, r, tenant, s, user)
		return
	}
	if state != stateNone {
		a.view(w, r, http.StatusConflict, tenant, s, user.ID, "", "A second factor cannot be set up now.")
		return
	}
	var limited *ratelimit.LimitedError
	switch err := a.o.Factors.Confirm(r.Context(), tenant, user.ID, code); {
	case err == nil:
		a.record(r, tenant, "user.mfa_enroll", audit.Success, user, "")
		a.usedUp(r, tenant, user.ID)
		// The code proved the factor in this session, so it counts as signed in
		// with it: the next request of an application does not ask again.
		amr := session.PasswordAndTOTP
		if slices.Contains(s.AMR, sso.Federated) {
			amr = session.FederatedAndTOTP
		}
		if _, err := a.o.SSO.SetAMR(r.Context(), tenant, s.ID, amr); err != nil {
			a.o.Logger.Error("cannot record the second factor in the session", "tenant", logsafe.Clean(tenant), "error", err.Error())
		}
		// The recovery codes of the new factor are shown here, once. The factor
		// stands without them: the user can make them later.
		codes, err := a.o.Factors.NewRecoveryCodes(r.Context(), tenant, user.ID)
		if err != nil {
			a.o.Logger.Error("cannot make recovery codes", "tenant", logsafe.Clean(tenant), "error", err.Error())
		}
		a.viewCodes(w, r, http.StatusOK, tenant, s, user.ID, "The second factor is on.", "", codes)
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

// regenerate makes new recovery codes, which void the old ones. It needs the
// password and a code of the factor, like the removal of the factor.
func (a *Account) regenerate(w http.ResponseWriter, r *http.Request, tenant string, s sso.Session, user directory.User, state, secret, code string) {
	const action = "user.mfa_recovery_regenerate"
	if state != stateEnrolled && state != stateMandatory {
		a.view(w, r, http.StatusConflict, tenant, s, user.ID, "", "There are no recovery codes without a second factor.")
		return
	}
	if !a.password(w, r, tenant, action, s, user, secret) {
		return
	}
	var limited *ratelimit.LimitedError
	switch err := a.o.Factors.Verify(r.Context(), tenant, user.ID, code); {
	case err == nil:
	case errors.As(err, &limited):
		w.Header().Set("Retry-After", strconv.Itoa(limited.Seconds()))
		a.record(r, tenant, action, audit.Failure, user, "rate_limited")
		a.view(w, r, http.StatusTooManyRequests, tenant, s, user.ID, "", "Too many attempts. Wait a while and try again.")
		return
	case errors.Is(err, totp.ErrInvalidCode):
		a.record(r, tenant, action, audit.Failure, user, "invalid_code")
		a.view(w, r, http.StatusUnauthorized, tenant, s, user.ID, "", "The code is not right.")
		return
	case errors.Is(err, totp.ErrNoFactor): // removed meanwhile
		a.view(w, r, http.StatusConflict, tenant, s, user.ID, "", "There are no recovery codes without a second factor.")
		return
	default:
		a.serverError(w, "cannot check a code", tenant, err)
		return
	}
	codes, err := a.o.Factors.NewRecoveryCodes(r.Context(), tenant, user.ID)
	if errors.Is(err, totp.ErrNoFactor) || errors.Is(err, totp.ErrNoUser) {
		a.view(w, r, http.StatusConflict, tenant, s, user.ID, "", "There are no recovery codes without a second factor.")
		return
	}
	if err != nil {
		a.serverError(w, "cannot make recovery codes", tenant, err)
		return
	}
	a.record(r, tenant, action, audit.Success, user, "")
	a.viewCodes(w, r, http.StatusOK, tenant, s, user.ID, "New recovery codes are made.", "", codes)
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

// needCode answers a set-up that came without the enrolment code.
func (a *Account) needCode(w http.ResponseWriter, r *http.Request, tenant string, s sso.Session, user directory.User) {
	a.record(r, tenant, "user.mfa_enroll", audit.Failure, user, "enrolment_code_required")
	a.view(w, r, http.StatusUnauthorized, tenant, s, user.ID, "", "Type the enrolment code first.")
}

// send queues a code for the user.
func (a *Account) send(w http.ResponseWriter, r *http.Request, tenant string, s sso.Session, user directory.User, state string) {
	if state != stateProof {
		a.view(w, r, http.StatusConflict, tenant, s, user.ID, "", "A code is not needed now.")
		return
	}
	err := mail.ErrNotConfigured
	if a.o.Enrol != nil {
		err = a.o.Enrol.Send(r.Context(), tenant, user)
	}
	var limited *ratelimit.LimitedError
	switch {
	case err == nil:
		a.record(r, tenant, "user.mfa_enrol_code_send", audit.Success, user, "")
		a.view(w, r, http.StatusOK, tenant, s, user.ID, "A code was sent to your email address. It works for 10 minutes.", "")
	case errors.As(err, &limited):
		w.Header().Set("Retry-After", strconv.Itoa(limited.Seconds()))
		a.record(r, tenant, "user.mfa_enrol_code_send", audit.Failure, user, "rate_limited")
		a.view(w, r, http.StatusTooManyRequests, tenant, s, user.ID, "", "Too many attempts. Wait a while and try again.")
	case errors.Is(err, mail.ErrNotConfigured), errors.Is(err, mail.ErrNoRecipient):
		a.record(r, tenant, "user.mfa_enrol_code_send", audit.Failure, user, "unavailable")
		a.view(w, r, http.StatusConflict, tenant, s, user.ID, "", "A code cannot be sent to your email address. Ask an administrator for a code.")
	default:
		a.serverError(w, "cannot send an enrolment code", tenant, err)
	}
}

// prove checks the code that the user typed. A right one lets this session set
// up the factor.
func (a *Account) prove(w http.ResponseWriter, r *http.Request, tenant string, s sso.Session, user directory.User, state, input string) {
	if state != stateProof {
		a.view(w, r, http.StatusConflict, tenant, s, user.ID, "", "A code is not needed now.")
		return
	}
	if a.o.Enrol == nil {
		a.view(w, r, http.StatusUnauthorized, tenant, s, user.ID, "", "The code is not right, or it has expired. Ask for a new one.")
		return
	}
	source, err := a.o.Enrol.Prove(r.Context(), tenant, user.ID, input, bondOf(s))
	var limited *ratelimit.LimitedError
	switch {
	case err == nil:
		a.recordProof(r, tenant, audit.Success, user, source, "")
		a.view(w, r, http.StatusOK, tenant, s, user.ID, "The code is right. Type your password to set up your authenticator app.", "")
	case errors.As(err, &limited):
		w.Header().Set("Retry-After", strconv.Itoa(limited.Seconds()))
		a.recordProof(r, tenant, audit.Failure, user, "", "rate_limited")
		a.view(w, r, http.StatusTooManyRequests, tenant, s, user.ID, "", "Too many attempts. Wait a while and try again.")
	case errors.Is(err, enrolcode.ErrInvalid):
		a.recordProof(r, tenant, audit.Failure, user, "", "invalid_code")
		a.view(w, r, http.StatusUnauthorized, tenant, s, user.ID, "", "The code is not right, or it has expired. Ask for a new one.")
	default:
		a.serverError(w, "cannot check an enrolment code", tenant, err)
	}
}

func (a *Account) recordProof(r *http.Request, tenant, outcome string, user directory.User, source, reason string) {
	details := map[string]any{"via": "account"}
	if source != "" {
		details["source"] = source
	}
	if reason != "" {
		details["reason"] = reason
	}
	a.o.Audit.Record(r.Context(), audit.Event{
		Tenant: tenant, Action: "user.mfa_enrol_proof", Outcome: outcome,
		Actor: audit.Actor{Type: audit.User, ID: user.Subject(), Realm: tenant}, Target: audit.Target{Type: "user", ID: user.Subject()},
		Details: details,
	})
}

// usedUp deletes the code of a user whose factor is set up now.
func (a *Account) usedUp(r *http.Request, tenant string, user pgtype.UUID) {
	if a.o.Enrol == nil {
		return
	}
	if err := a.o.Enrol.Store.Forget(r.Context(), tenant, user); err != nil {
		a.o.Logger.Error("cannot delete an enrolment code", "tenant", logsafe.Clean(tenant), "error", err.Error())
	}
}
