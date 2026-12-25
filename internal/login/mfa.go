package login

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"html/template"
	"log/slog"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/tugrahq/tugra/internal/audit"
	"github.com/tugrahq/tugra/internal/clientip"
	"github.com/tugrahq/tugra/internal/directory"
	"github.com/tugrahq/tugra/internal/enrolcode"
	"github.com/tugrahq/tugra/internal/logsafe"
	"github.com/tugrahq/tugra/internal/mail"
	"github.com/tugrahq/tugra/internal/onetime"
	"github.com/tugrahq/tugra/internal/page"
	"github.com/tugrahq/tugra/internal/passkey"
	"github.com/tugrahq/tugra/internal/ratelimit"
	"github.com/tugrahq/tugra/internal/signin"
	"github.com/tugrahq/tugra/internal/sso"
	"github.com/tugrahq/tugra/internal/totp"
)

// MFAPath is the page of the second step below the issuer of a tenant. A
// sign-in whose password was right, or that a custom login page accepted, is
// sent there with the id of the step as the "step" parameter, if the user has a
// second factor or the tenant requires one.
const MFAPath = "/login/mfa"

// Step is what a user has to do after the password.
type Step string

// The steps. StepNone means that the sign-in is complete.
const (
	StepNone Step = ""
	// StepVerify asks for a code of the factor that the user has.
	StepVerify Step = "verify"
	// StepEnroll sets up a factor first: the tenant requires one and the user has
	// none.
	StepEnroll Step = "enroll"
	// StepCodes shows the recovery codes of a factor that was just set up, once,
	// and then goes on. Only the confirmation of a factor makes one.
	StepCodes Step = "codes"
)

// How long a step waits. Setting up an app takes longer than typing a code.
const (
	verifyTTL = 5 * time.Minute
	enrollTTL = 15 * time.Minute
)

// Where a step comes from. A step that nobody registered for ends in an error
// page, so a sign-in never goes on without its second step.
const (
	// SourcePassword is the built-in sign-in page.
	SourcePassword = "password"
	// SourceLoginURL is the custom login page of a client.
	SourceLoginURL = "login_url"
	// SourceInvitation is the page that accepts an invitation. It sets up the
	// first factor of the invited user and signs nobody in.
	SourceInvitation = "invitation"
	// SourceSocial is a sign-in with Google or Apple.
	SourceSocial = "social"
	// SourcePasskey is a sign-in with a passkey that did not check the user.
	SourcePasskey = "passkey"
)

// stepData is what the one-time token of a step holds, besides the user, which
// is its subject. It holds no secret: the binding cookie is kept as a hash.
type stepData struct {
	Kind   Step   `json:"kind"`
	Source string `json:"source"`
	Client string `json:"client"`
	// CookieID and Binding name the binding cookie and hash its value, so that
	// only the browser that passed the first step can take the second.
	CookieID string `json:"cookie_id"`
	Binding  []byte `json:"binding"`
	// Payload is what the source needs to go on. The step does not read it.
	Payload []byte `json:"payload"`
	// Second is the amr of a passkey that answered the step. It is set by Submit
	// only, in memory, to hand it to the source.
	Second []string `json:"-"`
	// Proved says that the first factor needs no enrolment code: the step was
	// made right after the user proved control of the email address, by
	// accepting an invitation.
	Proved bool `json:"proved,omitempty"`
}

// Passed is what a source gets when the user has proved the second factor.
type Passed struct {
	Tenant string
	// IssuerURL is the issuer of the tenant.
	IssuerURL string
	// User is the id of the user. The second factor was theirs.
	User pgtype.UUID
	// Client is the client of the authorization request.
	Client string
	// Payload is what the source gave to Begin.
	Payload []byte
	// Second is the amr of the second step when it was not a code of the
	// authenticator app: a passkey. It is empty for a code.
	Second []string
}

// AMR is the amr of the sign-in. first is what the sign-in would have after a
// code of the app (such as session.PasswordAndTOTP): the first step, then otp
// and mfa. A passkey in place of the code replaces them.
func (p Passed) AMR(first []string) []string {
	if len(p.Second) == 0 {
		return first
	}
	return append([]string{first[0]}, p.Second...)
}

// Finisher goes on with a sign-in whose second factor worked. It starts the
// single sign-on session with the amr value pwd, otp and mfa, and answers the
// request.
type Finisher func(w http.ResponseWriter, r *http.Request, p Passed)

// Refusal tells a source that the second factor of one of its sign-ins did not
// work: the code was wrong, or the user tried too often. The source may count
// and audit it in its own words. It writes nothing to the response.
type Refusal func(r *http.Request, p Passed)

// SecondOptions are what the second step needs.
type SecondOptions struct {
	Pool    *pgxpool.Pool
	Factors *totp.Store
	// Steps keeps the steps that wait.
	Steps *onetime.Store
	// Enrol sends and checks the codes that set up the first factor under the
	// required policy. Without it only an invitation sets one up there.
	Enrol *enrolcode.Service
	SSO   *sso.Service
	Audit *audit.Recorder
	// Passkeys lets a user answer with a passkey. It may be nil.
	Passkeys *passkey.Store
	// Limiter counts the starts and the answers of passkeys. It may be nil.
	Limiter *ratelimit.Limiter
	// ClientIP finds the address of the browser.
	ClientIP *clientip.Resolver
	// PublicURL is TUGRA_PUBLIC_URL, where forms must come from.
	PublicURL string
	// CSRFKeys sign the tokens of the forms.
	CSRFKeys [][]byte
	Logger   *slog.Logger
}

// SecondFactor is the second step of a sign-in in the browser: it asks the
// user for a code, or lets the user set up a factor first. It serves the page
// of that step and hands the sign-in back to its source afterwards.
type SecondFactor struct {
	o         SecondOptions
	csrf      page.CSRF
	finishers map[string]Finisher
	refusals  map[string]Refusal
}

// NewSecondFactor returns the second step. Sources register themselves with
// Handle before the server starts.
func NewSecondFactor(o SecondOptions) *SecondFactor {
	return &SecondFactor{o: o, csrf: page.NewCSRF(o.CSRFKeys...), finishers: map[string]Finisher{SourceInvitation: invitationDone}, refusals: map[string]Refusal{}}
}

// Handle says how the sign-ins of source go on after the second step.
func (s *SecondFactor) Handle(source string, f Finisher) { s.finishers[source] = f }

// HandleRefusal says what the source does when the second factor of one of its
// sign-ins does not work.
func (s *SecondFactor) HandleRefusal(source string, f Refusal) { s.refusals[source] = f }

// Needs says what the user has to do after the password: type a code if there
// is a confirmed factor, whatever the policy says, and set one up if the tenant
// requires it.
func (s *SecondFactor) Needs(ctx context.Context, tenant string, user pgtype.UUID) (Step, error) {
	return s.needs(ctx, tenant, user, true)
}

// NeedsAfterPasskey is Needs for a user who signed in with a passkey that did
// not check the user: a passkey does not answer for another one, so only a code
// of the app, or the policy, asks for more.
func (s *SecondFactor) NeedsAfterPasskey(ctx context.Context, tenant string, user pgtype.UUID) (Step, error) {
	return s.needs(ctx, tenant, user, false)
}

func (s *SecondFactor) needs(ctx context.Context, tenant string, user pgtype.UUID, passkeys bool) (Step, error) {
	confirmed, err := s.o.Factors.Confirmed(ctx, tenant, user)
	if err == nil && !confirmed && passkeys && s.o.Passkeys != nil {
		var n int
		n, err = s.o.Passkeys.Count(ctx, tenant, user)
		confirmed = n > 0
	}
	if err != nil {
		return StepNone, err
	}
	if confirmed {
		return StepVerify, nil
	}
	policy, err := directory.GetMFAPolicy(ctx, s.o.Pool, tenant)
	if err != nil {
		return StepNone, err
	}
	if policy == directory.MFARequired {
		return StepEnroll, nil
	}
	return StepNone, nil
}

// Begin leaves the sign-in of user waiting for its second step and sends the
// browser to the page. kind comes from Needs. No session and no cookie of one
// exist yet. The step is bound to this browser by a cookie of its own. It
// answers with a page if it cannot do that.
func (s *SecondFactor) Begin(w http.ResponseWriter, r *http.Request, tenant, issuerURL string, user pgtype.UUID, kind Step, source, client string, payload []byte) {
	s.begin(w, r, tenant, issuerURL, user, kind, source, client, payload, false)
}

// BeginProved is Begin for a sign-in whose first step proved control of the
// email address of the user (a provider that vouches for it), so that a user
// without a factor sets one up without an enrolment code. kind comes from
// Needs; for StepVerify, proved changes nothing.
func (s *SecondFactor) BeginProved(w http.ResponseWriter, r *http.Request, tenant, issuerURL string, user pgtype.UUID, kind Step, source, client string, payload []byte) {
	s.begin(w, r, tenant, issuerURL, user, kind, source, client, payload, true)
}

// BeginEnrolment is Begin for the set-up of the first factor of a user who just
// proved control of the email address, which is what accepting an invitation
// does. It asks for no enrolment code, and the source is SourceInvitation.
func (s *SecondFactor) BeginEnrolment(w http.ResponseWriter, r *http.Request, tenant, issuerURL string, user pgtype.UUID) {
	s.begin(w, r, tenant, issuerURL, user, StepEnroll, SourceInvitation, "", nil, true)
}

func (s *SecondFactor) begin(w http.ResponseWriter, r *http.Request, tenant, issuerURL string, user pgtype.UUID, kind Step, source, client string, payload []byte, proved bool) {
	value := make([]byte, 32)
	_, _ = rand.Read(value) // never fails since Go 1.24
	cookie := base64.RawURLEncoding.EncodeToString(value)
	id := make([]byte, 8)
	_, _ = rand.Read(id)
	ttl := verifyTTL
	if kind == StepEnroll {
		ttl = enrollTTL
	}
	cookieID := hex.EncodeToString(id)
	data, err := json.Marshal(stepData{Kind: kind, Source: source, Client: client, CookieID: cookieID, Binding: hashOf(cookie), Payload: payload, Proved: proved})
	var step string
	if err == nil {
		step, err = s.o.Steps.Issue(r.Context(), onetime.Params{
			Tenant: tenant, Purpose: directory.PurposeMFAStep, Subject: directory.UUIDString(user), TTL: ttl, Data: data,
		})
	}
	if err != nil {
		s.serverError(w, "cannot store the second step", tenant, err)
		return
	}
	http.SetCookie(w, s.o.SSO.Cookies().Binding(tenant, cookieID, cookie, ttl))
	page.Headers(w)
	w.Header().Set("Location", issuerURL+MFAPath+"?"+url.Values{"step": {step}}.Encode())
	w.WriteHeader(http.StatusSeeOther)
}

func hashOf(s string) []byte {
	sum := sha256.Sum256([]byte(s))
	return sum[:]
}

var verifyPage = page.MustParse(`{{define "content"}}{{if not .Code}}<h1>Use your passkey</h1>
<p>Use the passkey of this account to finish signing in.</p>{{else if .Recovery}}<h1>Use a recovery code</h1>
<p>Type one of the recovery codes that you saved when you set up your second factor. Each code works once.</p>{{else}}<h1>Enter your code</h1>
<p>Open your authenticator app and type the 6-digit code it shows.</p>{{end}}
{{if .Error}}<p class="alert" id="error" role="alert">{{.Error}}</p>
{{end}}{{if .Code}}<form method="post" action="mfa{{if .Recovery}}?recovery=1{{end}}">
<input type="hidden" name="step" value="{{.Step}}">
<input type="hidden" name="csrf" value="{{.CSRF}}">
{{if .Recovery}}<label for="code">Recovery code</label>
<input id="code" name="code" type="text" autocomplete="off" autocapitalize="none" autocorrect="off" spellcheck="false" pattern="[A-Za-z0-9 \-]*" maxlength="20" required autofocus{{if .Error}} aria-describedby="error"{{end}}>{{else}}<label for="code">Code</label>
<input id="code" name="code" type="text" inputmode="numeric" autocomplete="one-time-code" autocapitalize="none" autocorrect="off" spellcheck="false" pattern="[0-9 ]*" required autofocus{{if .Error}} aria-describedby="error"{{end}}>{{end}}
<button type="submit">Continue</button>
</form>
{{if .Recovery}}<p><a href="mfa?step={{.Step}}">Use the code of the app</a></p>{{else}}<p><a href="mfa?step={{.Step}}&amp;recovery=1">Use a recovery code</a></p>{{end}}{{end}}{{if .Passkey}}<form method="post" action="mfa">
<input type="hidden" name="step" value="{{.Step}}">
<input type="hidden" name="csrf" value="{{.CSRF}}">
<input type="hidden" name="action" value="passkey_start">
<button type="submit"{{if .Code}} class="secondary"{{end}}>Use a passkey</button>
</form>{{end}}{{end}}`)

// codesPage shows the recovery codes of a factor that was just set up. They are
// not stored anywhere that can be read back, so this is the only time.
var codesPage = page.MustParse(`{{define "content"}}<h1>Save your recovery codes</h1>
{{if .Codes}}<p>If you lose your authenticator app, each of these codes lets you sign in once. They are shown only now. Keep them somewhere safe, apart from your password.</p>
<ul class="codes">{{range .Codes}}<li>{{.}}</li>
{{end}}</ul>{{else}}<p>Your recovery codes were shown once, and cannot be shown again. You can make new ones on your account page.</p>{{end}}
<form method="post" action="mfa">
<input type="hidden" name="step" value="{{.Step}}">
<input type="hidden" name="csrf" value="{{.CSRF}}">
<button type="submit">{{if .Codes}}I saved them{{else}}Continue{{end}}</button>
</form>{{end}}`)

// proofPage asks for the code that proves who is setting up the first factor.
// The page of the account uses it as well: both have forms that go to "mfa".
var proofPage = page.MustParse(`{{define "content"}}<h1>Confirm that it is you</h1>
<p>This site requires a second factor. To set up the first one, you need a code besides your password.</p>
{{if .Message}}<p role="status" id="status">{{.Message}}</p>
{{end}}{{if .Error}}<p class="alert" id="error" role="alert">{{.Error}}</p>
{{end}}<form method="post" action="mfa">
{{range .Fields}}<input type="hidden" name="{{.Name}}" value="{{.Value}}">
{{end}}<input type="hidden" name="action" value="send">
<p>We can send a code to your email address.</p>
<button type="submit" class="secondary">Send a code by email</button>
</form>
<form method="post" action="mfa">
{{range .Fields}}<input type="hidden" name="{{.Name}}" value="{{.Value}}">
{{end}}<input type="hidden" name="action" value="prove">
<label for="enrolment-code">Enrolment code</label>
<input id="enrolment-code" name="enrolment_code" type="text" inputmode="numeric" autocomplete="one-time-code" autocapitalize="none" autocorrect="off" spellcheck="false" pattern="[0-9 \-]*" required{{if .Error}} aria-describedby="error"{{end}}>
<button type="submit">Continue</button>
</form>
<p class="muted">If you cannot get email, ask an administrator for a code.</p>{{end}}`)

// invitationPage is what the user sees when the first factor is set up right
// after accepting an invitation.
var invitationPage = page.MustParse(`{{define "content"}}<h1>Your second factor is on</h1>
<p>Go to the application and sign in with your email address and password. It will ask for a code of your app.</p>{{end}}`)

var startPage = page.MustParse(`{{define "content"}}<h1>Set up a second factor</h1>
<p>This site requires a second factor. You need an authenticator app on your phone or computer.</p>
{{if .Error}}<p class="alert" id="error" role="alert">{{.Error}}</p>
{{end}}<form method="post" action="mfa">
<input type="hidden" name="step" value="{{.Step}}">
<input type="hidden" name="csrf" value="{{.CSRF}}">
<input type="hidden" name="action" value="setup">
<button type="submit">Set up</button>
</form>{{end}}`)

// setupPage shows a new secret and asks for the first code of it. The page of
// the account uses it as well: both have a form that goes to "mfa".
var setupPage = page.MustParse(`{{define "content"}}<h1>Set up your authenticator app</h1>
<p>Scan this QR code with an authenticator app. If you cannot scan it, type the key into the app.</p>
<p class="qr"><img src="{{.QR}}" alt="QR code of your key for the authenticator app"></p>
<p>Key: <span class="secret">{{.Secret}}</span></p>
<p>Then type the 6-digit code that the app shows.</p>
{{if .Error}}<p class="alert" id="error" role="alert">{{.Error}}</p>
{{end}}<form method="post" action="mfa">
{{range .Fields}}<input type="hidden" name="{{.Name}}" value="{{.Value}}">
{{end}}<input type="hidden" name="action" value="confirm">
<label for="code">Code</label>
<input id="code" name="code" type="text" inputmode="numeric" autocomplete="one-time-code" autocapitalize="none" autocorrect="off" spellcheck="false" pattern="[0-9 ]*" required autofocus{{if .Error}} aria-describedby="error"{{end}}>
<button type="submit">Confirm</button>
</form>{{end}}`)

type field struct{ Name, Value string }

type setupData struct {
	QR     template.URL
	Secret string
	Error  string
	Fields []field
}

type stepForm struct {
	Step, CSRF, Error string
	// Recovery asks for a recovery code instead of the code of the app.
	Recovery bool
	// Code says that the user has the app (or a recovery code); Passkey, that
	// the user may answer with a passkey. At least one is true.
	Code, Passkey bool
}

type codesForm struct {
	Step, CSRF string
	Codes      []string
}

type proofForm struct {
	Fields         []field
	Message, Error string
}

// invitationDone ends the set-up that follows an invitation: nobody signs in, as
// the person did not type the password.
func invitationDone(w http.ResponseWriter, _ *http.Request, _ Passed) {
	invitationPage.Render(w, http.StatusOK, "Your second factor is on", nil)
}

// bound is what the form tokens of a step are bound to.
func bound(step string) string { return "mfa:" + step }

// bindingOf names the step for the proof of an enrolment code. The step is a
// secret of the browser that holds it.
func bindingOf(step string) string { return "step:" + step }

// Show serves GET: the page of the second step.
func (s *SecondFactor) Show(w http.ResponseWriter, r *http.Request, tenant, _ string) {
	step := r.URL.Query().Get("step")
	data, user, ok := s.open(w, r, tenant, step)
	if !ok {
		return
	}
	s.render(w, r, http.StatusOK, tenant, step, data, user, "")
}

// proved says whether the user of the step may set up the first factor: the step
// came from an invitation, or an enrolment code was proved for it. It answers
// and returns false on an error.
func (s *SecondFactor) proved(w http.ResponseWriter, r *http.Request, tenant, step string, data stepData, user pgtype.UUID) (bool, bool) {
	if data.Proved {
		return true, true
	}
	if s.o.Enrol == nil {
		return false, true
	}
	ok, err := s.o.Enrol.Store.Proved(r.Context(), tenant, user, bindingOf(step))
	if err != nil {
		s.serverError(w, "cannot read the enrolment code", tenant, err)
		return false, false
	}
	return ok, true
}

func (s *SecondFactor) render(w http.ResponseWriter, r *http.Request, status int, tenant, step string, data stepData, user pgtype.UUID, message string) {
	f := stepForm{Step: step, CSRF: s.csrf.Token(tenant, bound(step)), Error: message, Recovery: r.URL.Query().Get("recovery") == "1"}
	if data.Kind == StepCodes {
		codesPage.Render(w, status, "Your recovery codes", codesForm{Step: step, CSRF: f.CSRF})
		return
	}
	if data.Kind == StepEnroll {
		proved, ok := s.proved(w, r, tenant, step, data, user)
		if !ok {
			return
		}
		if !proved {
			s.askProof(w, status, tenant, step, "", message)
			return
		}
		startPage.Render(w, status, "Set up a second factor", f)
		return
	}
	// A passkey does not follow a passkey.
	f.Code, f.Passkey = true, false
	if s.o.Passkeys != nil && data.Source != SourcePasskey {
		n, err := s.o.Passkeys.Count(r.Context(), tenant, user)
		if err != nil {
			s.serverError(w, "cannot read the passkeys", tenant, err)
			return
		}
		f.Passkey = n > 0
	}
	if f.Passkey {
		confirmed, err := s.o.Factors.Confirmed(r.Context(), tenant, user)
		if err != nil {
			s.serverError(w, "cannot read the second factor", tenant, err)
			return
		}
		f.Code = confirmed
	}
	verifyPage.Render(w, status, "Enter your code", f)
}

// askProof shows the page that asks for an enrolment code.
func (s *SecondFactor) askProof(w http.ResponseWriter, status int, tenant, step, notice, problem string) {
	proofPage.Render(w, status, "Confirm that it is you", proofForm{
		Fields:  []field{{"step", step}, {"csrf", s.csrf.Token(tenant, bound(step))}},
		Message: notice, Error: problem,
	})
}

// open reads the step and checks that this browser is the one that passed the
// first step. It answers and returns false otherwise. A step that is unknown,
// expired or used is not told apart from the others.
func (s *SecondFactor) open(w http.ResponseWriter, r *http.Request, tenant, step string) (stepData, pgtype.UUID, bool) {
	var data stepData
	var user pgtype.UUID
	pending, err := s.o.Steps.Peek(r.Context(), tenant, directory.PurposeMFAStep, step)
	if errors.Is(err, onetime.ErrInvalid) {
		expired(w)
		return data, user, false
	}
	if err == nil {
		err = json.Unmarshal(pending.Data, &data)
	}
	if err == nil {
		err = user.Scan(pending.Subject)
	}
	if err != nil {
		s.serverError(w, "cannot read the second step", tenant, err)
		return data, user, false
	}
	cookie, err := r.Cookie(s.o.SSO.Cookies().BindingName(data.CookieID))
	if err != nil || subtle.ConstantTimeCompare(hashOf(cookie.Value), data.Binding) != 1 {
		page.Error(w, http.StatusBadRequest, "Cannot sign in", "This sign-in was started in another browser. Go back to the application and start again.")
		return data, user, false
	}
	return data, user, true
}

// Submit serves POST: a code, or a step of the set-up.
func (s *SecondFactor) Submit(w http.ResponseWriter, r *http.Request, tenant, issuerURL string) {
	if !page.SameOrigin(r, s.o.PublicURL) {
		page.Error(w, http.StatusForbidden, "Cannot sign in", "The form did not come from this site. Go back to the application and start again.")
		return
	}
	values, ok := readForm(w, r)
	if !ok {
		return
	}
	step := values.Get("step")
	if !s.csrf.Valid(tenant, bound(step), values.Get("csrf")) {
		page.Error(w, http.StatusForbidden, "Cannot sign in", "The form has expired. Go back to the application and start again.")
		return
	}
	data, user, ok := s.open(w, r, tenant, step)
	if !ok {
		return
	}
	code := values.Get("code")
	if data.Kind == StepCodes {
		// The factor is set up and its codes were shown: go on.
		s.complete(w, r, tenant, issuerURL, step, data, user)
		return
	}
	if data.Kind == StepEnroll {
		proved, ok := s.proved(w, r, tenant, step, data, user)
		if !ok {
			return
		}
		if !proved {
			s.proof(w, r, tenant, step, data, user, values)
			return
		}
	}
	switch {
	case data.Kind == StepVerify && values.Get("action") == "passkey_start":
		s.passkeyStart(w, r, tenant, step, data, user)
		return
	case data.Kind == StepVerify && values.Get("action") == "passkey":
		var second []string
		if second, ok = s.passkeyFinish(w, r, tenant, step, data, user, values.Get("ceremony"), values.Get("response")); !ok {
			return
		}
		data.Second = second
	case data.Kind == StepVerify:
		if err := s.o.Factors.Verify(r.Context(), tenant, user, code); err != nil {
			s.refused(w, r, tenant, step, data, user, "user.mfa_verify", err)
			return
		}
	case values.Get("action") == "setup":
		s.setup(w, r, tenant, step, user, "")
		return
	default:
		switch err := s.o.Factors.Confirm(r.Context(), tenant, user, code); {
		case err == nil:
			s.record(r, tenant, "user.mfa_enroll", audit.Success, data, user, "")
			s.usedUp(r, tenant, user)
			if s.showCodes(w, r, tenant, data, user) {
				return
			}
		case errors.Is(err, totp.ErrNoFactor):
			// The set-up is gone: it is too old, or somebody reset the factor.
			s.setup(w, r, tenant, step, user, "The set-up has expired. Scan the new code.")
			return
		case errors.Is(err, totp.ErrEnrolled):
			expired(w) // the user has a factor now, and signs in again
			return
		default:
			s.refused(w, r, tenant, step, data, user, "user.mfa_enroll", err)
			return
		}
	}
	s.complete(w, r, tenant, issuerURL, step, data, user)
}

// showCodes makes the recovery codes of the factor that was just confirmed and
// shows them once, on a page that goes on with the sign-in. The step is
// replaced by one of the kind StepCodes, which only this call makes. It returns
// false, and shows nothing, if it cannot: the factor stands, and the user can
// make codes on the account page.
func (s *SecondFactor) showCodes(w http.ResponseWriter, r *http.Request, tenant string, data stepData, user pgtype.UUID) bool {
	codes, err := s.o.Factors.NewRecoveryCodes(r.Context(), tenant, user)
	var next string
	if err == nil {
		data.Kind = StepCodes
		var raw []byte
		raw, err = json.Marshal(data)
		if err == nil {
			next, err = s.o.Steps.Issue(r.Context(), onetime.Params{
				Tenant: tenant, Purpose: directory.PurposeMFAStep, Subject: directory.UUIDString(user), TTL: enrollTTL, Data: raw, Replace: true,
			})
		}
	}
	if err != nil {
		s.o.Logger.Error("cannot show the recovery codes", "tenant", logsafe.Clean(tenant), "error", err.Error())
		return false
	}
	codesPage.Render(w, http.StatusOK, "Your recovery codes", codesForm{Step: next, CSRF: s.csrf.Token(tenant, bound(next)), Codes: codes})
	return true
}

// complete uses up the step and hands the sign-in to its source.
func (s *SecondFactor) complete(w http.ResponseWriter, r *http.Request, tenant, issuerURL, step string, data stepData, user pgtype.UUID) {
	finish, known := s.finishers[data.Source]
	if _, err := s.o.Steps.Consume(r.Context(), tenant, directory.PurposeMFAStep, step); errors.Is(err, onetime.ErrInvalid) || (err == nil && !known) {
		expired(w) // used by a form that was sent twice
		return
	} else if err != nil {
		s.serverError(w, "cannot use the second step", tenant, err)
		return
	}
	finish(w, r, Passed{Tenant: tenant, IssuerURL: issuerURL, User: user, Client: data.Client, Payload: data.Payload, Second: data.Second})
}

// refused answers a code that does not work, or a user who tried too often.
func (s *SecondFactor) refused(w http.ResponseWriter, r *http.Request, tenant, step string, data stepData, user pgtype.UUID, action string, err error) {
	var limited *ratelimit.LimitedError
	switch {
	case errors.As(err, &limited):
		w.Header().Set("Retry-After", strconv.Itoa(limited.Seconds()))
		s.record(r, tenant, action, audit.Failure, data, user, "rate_limited")
		s.refusedBy(r, tenant, data, user)
		s.again(w, r, http.StatusTooManyRequests, tenant, step, data, user, "Too many attempts. Wait a while and try again.")
	case errors.Is(err, totp.ErrInvalidCode):
		s.record(r, tenant, action, audit.Failure, data, user, "invalid_code")
		s.refusedBy(r, tenant, data, user)
		s.again(w, r, http.StatusUnauthorized, tenant, step, data, user, "The code is not right. Check the code in your app and try again.")
	case errors.Is(err, totp.ErrNoFactor):
		expired(w) // somebody removed the factor meanwhile
	default:
		s.serverError(w, "cannot check a code", tenant, err)
	}
}

// refusedBy tells the source of the step that its sign-in was refused.
func (s *SecondFactor) refusedBy(r *http.Request, tenant string, data stepData, user pgtype.UUID) {
	if f, ok := s.refusals[data.Source]; ok {
		f(r, Passed{Tenant: tenant, User: user, Client: data.Client, Payload: data.Payload})
	}
}

// again shows the step once more with a message. The set-up of a new factor
// cannot show its secret again, so it makes a new one.
func (s *SecondFactor) again(w http.ResponseWriter, r *http.Request, status int, tenant, step string, data stepData, user pgtype.UUID, message string) {
	if data.Kind == StepVerify {
		s.render(w, r, status, tenant, step, data, user, message)
		return
	}
	s.setupAs(w, r, status, tenant, step, user, message+" A new key was made, so scan the new code.")
}

// setup starts the set-up of a factor and shows its secret.
func (s *SecondFactor) setup(w http.ResponseWriter, r *http.Request, tenant, step string, user pgtype.UUID, message string) {
	s.setupAs(w, r, http.StatusOK, tenant, step, user, message)
}

func (s *SecondFactor) setupAs(w http.ResponseWriter, r *http.Request, status int, tenant, step string, user pgtype.UUID, message string) {
	account, err := directory.GetUser(r.Context(), s.o.Pool, tenant, user)
	var enrolment totp.Enrolment
	if err == nil {
		enrolment, err = s.o.Factors.Enroll(r.Context(), tenant, user, signin.Label(r.Context(), s.o.Pool, tenant), signin.Account(account))
	}
	if errors.Is(err, totp.ErrEnrolled) || errors.Is(err, totp.ErrNoUser) || errors.Is(err, directory.ErrNotFound) {
		expired(w)
		return
	}
	if err != nil {
		s.serverError(w, "cannot start the set-up of a second factor", tenant, err)
		return
	}
	showSetup(w, status, enrolment, message, []field{{"step", step}, {"csrf", s.csrf.Token(tenant, bound(step))}}, s.o.Logger)
}

// showSetup writes the page that shows a new secret.
func showSetup(w http.ResponseWriter, status int, e totp.Enrolment, message string, fields []field, logger *slog.Logger) {
	qr, ok := page.QR(e.URI)
	if !ok {
		logger.Error("cannot make the QR code of a second factor")
		page.Error(w, http.StatusInternalServerError, "Something went wrong", "Try again in a moment.")
		return
	}
	setupPage.RenderWithImages(w, status, "Set up your authenticator app", setupData{QR: qr, Secret: groups(e.Secret), Error: message, Fields: fields})
}

// groups writes a secret in groups of four characters, which is easier to type.
func groups(secret string) string {
	var out strings.Builder
	for i := 0; i < len(secret); i += 4 {
		if i > 0 {
			out.WriteByte(' ')
		}
		out.WriteString(secret[i:min(i+4, len(secret))])
	}
	return out.String()
}

// record audits a check of a code of the browser flow. The user is known by now:
// the password was right.
func (s *SecondFactor) record(r *http.Request, tenant, action, outcome string, data stepData, user pgtype.UUID, reason string) {
	subject := directory.UUIDString(user)
	details := map[string]any{"client": data.Client, "via": "browser"}
	if reason != "" {
		details["reason"] = reason
	}
	s.o.Audit.Record(r.Context(), audit.Event{
		Tenant: tenant, Action: action, Outcome: outcome,
		Actor: audit.Actor{Type: audit.User, ID: subject, Realm: tenant}, Target: audit.Target{Type: "user", ID: subject},
		Details: details,
	})
}

func (s *SecondFactor) serverError(w http.ResponseWriter, message, tenant string, err error) {
	s.o.Logger.Error(message, "tenant", logsafe.Clean(tenant), "error", err.Error())
	page.Error(w, http.StatusInternalServerError, "Something went wrong", "Try again in a moment.")
}

// proof handles a form of the step of a user who has not proved an enrolment
// code yet: the request for a code by email, or the code. Anything else shows
// the page that asks for it, and sets nothing up.
func (s *SecondFactor) proof(w http.ResponseWriter, r *http.Request, tenant, step string, data stepData, user pgtype.UUID, values url.Values) {
	switch values.Get("action") {
	case "send":
		s.send(w, r, tenant, step, data, user)
	case "prove":
		s.prove(w, r, tenant, step, data, user, values.Get("enrolment_code"))
	default:
		s.record(r, tenant, "user.mfa_enroll", audit.Failure, data, user, "enrolment_code_required")
		s.askProof(w, http.StatusUnauthorized, tenant, step, "", "Type the code that you got, or ask for one first.")
	}
}

// send queues a code for the user.
func (s *SecondFactor) send(w http.ResponseWriter, r *http.Request, tenant, step string, data stepData, user pgtype.UUID) {
	account, err := directory.GetUser(r.Context(), s.o.Pool, tenant, user)
	if err == nil && s.o.Enrol != nil {
		err = s.o.Enrol.Send(r.Context(), tenant, account)
	} else if err == nil {
		err = mail.ErrNotConfigured
	}
	var limited *ratelimit.LimitedError
	switch {
	case err == nil:
		s.record(r, tenant, "user.mfa_enrol_code_send", audit.Success, data, user, "")
		s.askProof(w, http.StatusOK, tenant, step, "A code was sent to your email address. It works for 10 minutes.", "")
	case errors.As(err, &limited):
		w.Header().Set("Retry-After", strconv.Itoa(limited.Seconds()))
		s.record(r, tenant, "user.mfa_enrol_code_send", audit.Failure, data, user, "rate_limited")
		s.askProof(w, http.StatusTooManyRequests, tenant, step, "", "Too many attempts. Wait a while and try again.")
	case errors.Is(err, mail.ErrNotConfigured), errors.Is(err, mail.ErrNoRecipient), errors.Is(err, directory.ErrNotFound):
		s.record(r, tenant, "user.mfa_enrol_code_send", audit.Failure, data, user, "unavailable")
		s.askProof(w, http.StatusConflict, tenant, step, "", "A code cannot be sent to your email address. Ask an administrator for a code.")
	default:
		s.serverError(w, "cannot send an enrolment code", tenant, err)
	}
}

// prove checks the code that the user typed. A right one lets this step, and no
// other, set up the factor.
func (s *SecondFactor) prove(w http.ResponseWriter, r *http.Request, tenant, step string, data stepData, user pgtype.UUID, input string) {
	if s.o.Enrol == nil {
		s.askProof(w, http.StatusUnauthorized, tenant, step, "", "The code is not right, or it has expired. Ask for a new one.")
		return
	}
	source, err := s.o.Enrol.Prove(r.Context(), tenant, user, input, bindingOf(step))
	var limited *ratelimit.LimitedError
	switch {
	case err == nil:
		s.recordProof(r, tenant, audit.Success, data, user, source, "")
		s.render(w, r, http.StatusOK, tenant, step, data, user, "")
	case errors.As(err, &limited):
		w.Header().Set("Retry-After", strconv.Itoa(limited.Seconds()))
		s.recordProof(r, tenant, audit.Failure, data, user, "", "rate_limited")
		s.askProof(w, http.StatusTooManyRequests, tenant, step, "", "Too many attempts. Wait a while and try again.")
	case errors.Is(err, enrolcode.ErrInvalid):
		s.recordProof(r, tenant, audit.Failure, data, user, "", "invalid_code")
		s.askProof(w, http.StatusUnauthorized, tenant, step, "", "The code is not right, or it has expired. Ask for a new one.")
	default:
		s.serverError(w, "cannot check an enrolment code", tenant, err)
	}
}

func (s *SecondFactor) recordProof(r *http.Request, tenant, outcome string, data stepData, user pgtype.UUID, source, reason string) {
	subject := directory.UUIDString(user)
	details := map[string]any{"client": data.Client, "via": "browser"}
	if source != "" {
		details["source"] = source
	}
	if reason != "" {
		details["reason"] = reason
	}
	s.o.Audit.Record(r.Context(), audit.Event{
		Tenant: tenant, Action: "user.mfa_enrol_proof", Outcome: outcome,
		Actor: audit.Actor{Type: audit.User, ID: subject, Realm: tenant}, Target: audit.Target{Type: "user", ID: subject},
		Details: details,
	})
}

// usedUp deletes the code of a user whose factor is set up now.
func (s *SecondFactor) usedUp(r *http.Request, tenant string, user pgtype.UUID) {
	if s.o.Enrol == nil {
		return
	}
	if err := s.o.Enrol.Store.Forget(r.Context(), tenant, user); err != nil {
		s.o.Logger.Error("cannot delete an enrolment code", "tenant", logsafe.Clean(tenant), "error", err.Error())
	}
}
