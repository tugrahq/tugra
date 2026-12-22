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
	"github.com/tugrahq/tugra/internal/directory"
	"github.com/tugrahq/tugra/internal/logsafe"
	"github.com/tugrahq/tugra/internal/onetime"
	"github.com/tugrahq/tugra/internal/page"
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
}

// Finisher goes on with a sign-in whose second factor worked. It starts the
// single sign-on session with the amr value pwd, otp and mfa, and answers the
// request.
type Finisher func(w http.ResponseWriter, r *http.Request, p Passed)

// SecondOptions are what the second step needs.
type SecondOptions struct {
	Pool    *pgxpool.Pool
	Factors *totp.Store
	// Steps keeps the steps that wait.
	Steps *onetime.Store
	SSO   *sso.Service
	Audit *audit.Recorder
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
}

// NewSecondFactor returns the second step. Sources register themselves with
// Handle before the server starts.
func NewSecondFactor(o SecondOptions) *SecondFactor {
	return &SecondFactor{o: o, csrf: page.NewCSRF(o.CSRFKeys...), finishers: map[string]Finisher{}}
}

// Handle says how the sign-ins of source go on after the second step.
func (s *SecondFactor) Handle(source string, f Finisher) { s.finishers[source] = f }

// Needs says what the user has to do after the password: type a code if there
// is a confirmed factor, whatever the policy says, and set one up if the tenant
// requires it.
func (s *SecondFactor) Needs(ctx context.Context, tenant string, user pgtype.UUID) (Step, error) {
	confirmed, err := s.o.Factors.Confirmed(ctx, tenant, user)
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
	data, err := json.Marshal(stepData{Kind: kind, Source: source, Client: client, CookieID: cookieID, Binding: hashOf(cookie), Payload: payload})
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

var verifyPage = page.MustParse(`{{define "content"}}<h1>Enter your code</h1>
<p>Open your authenticator app and type the 6-digit code it shows.</p>
{{if .Error}}<p class="alert" id="error" role="alert">{{.Error}}</p>
{{end}}<form method="post" action="mfa">
<input type="hidden" name="step" value="{{.Step}}">
<input type="hidden" name="csrf" value="{{.CSRF}}">
<label for="code">Code</label>
<input id="code" name="code" type="text" inputmode="numeric" autocomplete="one-time-code" autocapitalize="none" autocorrect="off" spellcheck="false" pattern="[0-9 ]*" required autofocus{{if .Error}} aria-describedby="error"{{end}}>
<button type="submit">Continue</button>
</form>{{end}}`)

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

type stepForm struct{ Step, CSRF, Error string }

// bound is what the form tokens of a step are bound to.
func bound(step string) string { return "mfa:" + step }

// Show serves GET: the page of the second step.
func (s *SecondFactor) Show(w http.ResponseWriter, r *http.Request, tenant, _ string) {
	step := r.URL.Query().Get("step")
	data, _, ok := s.open(w, r, tenant, step)
	if !ok {
		return
	}
	s.render(w, r, http.StatusOK, tenant, step, data.Kind, "")
}

func (s *SecondFactor) render(w http.ResponseWriter, _ *http.Request, status int, tenant, step string, kind Step, message string) {
	f := stepForm{Step: step, CSRF: s.csrf.Token(tenant, bound(step)), Error: message}
	if kind == StepEnroll {
		startPage.Render(w, status, "Set up a second factor", f)
		return
	}
	verifyPage.Render(w, status, "Enter your code", f)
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
	switch {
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
	finish, known := s.finishers[data.Source]
	if _, err := s.o.Steps.Consume(r.Context(), tenant, directory.PurposeMFAStep, step); errors.Is(err, onetime.ErrInvalid) || (err == nil && !known) {
		expired(w) // used by a form that was sent twice
		return
	} else if err != nil {
		s.serverError(w, "cannot use the second step", tenant, err)
		return
	}
	finish(w, r, Passed{Tenant: tenant, IssuerURL: issuerURL, User: user, Client: data.Client, Payload: data.Payload})
}

// refused answers a code that does not work, or a user who tried too often.
func (s *SecondFactor) refused(w http.ResponseWriter, r *http.Request, tenant, step string, data stepData, user pgtype.UUID, action string, err error) {
	var limited *ratelimit.LimitedError
	switch {
	case errors.As(err, &limited):
		w.Header().Set("Retry-After", strconv.Itoa(limited.Seconds()))
		s.record(r, tenant, action, audit.Failure, data, user, "rate_limited")
		s.again(w, r, http.StatusTooManyRequests, tenant, step, data, user, "Too many attempts. Wait a while and try again.")
	case errors.Is(err, totp.ErrInvalidCode):
		s.record(r, tenant, action, audit.Failure, data, user, "invalid_code")
		s.again(w, r, http.StatusUnauthorized, tenant, step, data, user, "The code is not right. Check the code in your app and try again.")
	case errors.Is(err, totp.ErrNoFactor):
		expired(w) // somebody removed the factor meanwhile
	default:
		s.serverError(w, "cannot check a code", tenant, err)
	}
}

// again shows the step once more with a message. The set-up of a new factor
// cannot show its secret again, so it makes a new one.
func (s *SecondFactor) again(w http.ResponseWriter, r *http.Request, status int, tenant, step string, data stepData, user pgtype.UUID, message string) {
	if data.Kind == StepVerify {
		s.render(w, r, status, tenant, step, data.Kind, message)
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
