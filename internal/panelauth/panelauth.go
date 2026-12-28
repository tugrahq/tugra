// Package panelauth is the sign-in of the admin panel and its session, as the
// panel's script calls it. The paths are below Prefix, in the API tree, so that
// the same origin serves the page and what it calls.
//
// The sign-in uses the checks of every other sign-in: the rate limits and the
// lockout of signin.Authenticator, the same answer for a wrong login, a wrong
// password and an account that may not use the panel, and the second factor
// with the rules of the realm (signin.NextStep): a code or a passkey if the
// user has a factor, and a set-up first if the policy is required.
package panelauth

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"mime"
	"net/http"
	"net/netip"
	"strconv"
	"time"

	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/tugrahq/tugra/internal/audit"
	"github.com/tugrahq/tugra/internal/clientip"
	"github.com/tugrahq/tugra/internal/directory"
	"github.com/tugrahq/tugra/internal/enrolcode"
	"github.com/tugrahq/tugra/internal/logsafe"
	"github.com/tugrahq/tugra/internal/onetime"
	"github.com/tugrahq/tugra/internal/page"
	"github.com/tugrahq/tugra/internal/panelsession"
	"github.com/tugrahq/tugra/internal/passkey"
	"github.com/tugrahq/tugra/internal/ratelimit"
	"github.com/tugrahq/tugra/internal/session"
	"github.com/tugrahq/tugra/internal/signin"
	"github.com/tugrahq/tugra/internal/totp"
)

// Prefix is where the endpoints are. It has to stay below /api/v1/, which the
// server routes to the management API, and is more specific than that.
const Prefix = "/api/v1/panel/"

const maxRequest = 16 << 10

// How long a challenge works. Setting up an app takes longer than typing a code.
const (
	verifyTTL = 5 * time.Minute
	enrollTTL = 15 * time.Minute
)

// The kinds of a challenge.
const (
	kindVerify = "verify"
	kindEnroll = "enroll"
)

// The statuses of a sign-in that is not finished, and of one that is.
const (
	statusAuthenticated         = "authenticated"
	statusMFARequired           = "mfa_required"
	statusMFAEnrollmentRequired = "mfa_enrollment_required"
)

// Options are what the endpoints need.
type Options struct {
	Pool          *pgxpool.Pool
	Sessions      *panelsession.Service
	Authenticator *signin.Authenticator
	Factors       *totp.Store
	// Passkeys checks a passkey as the second factor. It may be nil: the
	// installation has no passkeys then.
	Passkeys   *passkey.Store
	Challenges *onetime.Store
	Audit      *audit.Recorder
	// Limiter counts the lookups of challenges. Without it they are not limited.
	Limiter *ratelimit.Limiter
	// Enrol sends and checks the codes that set up the first factor under the
	// required policy. Without it nobody can set one up there.
	Enrol    *enrolcode.Service
	ClientIP *clientip.Resolver
	Logger   *slog.Logger
}

// Endpoint serves the sign-in and the session of the panel.
type Endpoint struct{ o Options }

// New returns the endpoints.
func New(o Options) *Endpoint { return &Endpoint{o: o} }

// Handler serves every path below Prefix.
func (e *Endpoint) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET "+Prefix+"session", e.Session)
	mux.HandleFunc("DELETE "+Prefix+"session", e.SignOut)
	mux.HandleFunc("POST "+Prefix+"sign-in", e.SignIn)
	mux.HandleFunc("POST "+Prefix+"sign-in/mfa", e.MFA)
	mux.HandleFunc("POST "+Prefix+"sign-in/mfa/passkey", e.MFAPasskeyOptions)
	mux.HandleFunc("POST "+Prefix+"sign-in/mfa/enroll", e.MFAEnroll)
	mux.HandleFunc("POST "+Prefix+"sign-in/mfa/confirm", e.MFAConfirm)
	mux.HandleFunc("POST "+Prefix+"sign-in/mfa/enrol-code", e.MFAEnrolCode)
	mux.HandleFunc(Prefix, func(w http.ResponseWriter, _ *http.Request) {
		headers(w)
		fail(w, http.StatusNotFound, "not_found")
	})
	return mux
}

type signInRequest struct {
	// Realm is the tenant of the user. Without it, the system realm.
	Realm    string `json:"realm"`
	Login    string `json:"login"`
	Password string `json:"password"`
}

type challengeRequest struct {
	Realm     string `json:"realm"`
	Challenge string `json:"challenge"`
	Code      string `json:"code"`
	// EnrolmentCode is the one-time code that sets up the first factor.
	EnrolmentCode string `json:"enrolment_code"`
	// Passkey is the answer of a passkey to the ceremony that sign-in/mfa/passkey
	// started, in place of Code.
	Passkey *passkeyAnswer `json:"passkey"`
}

type passkeyAnswer struct {
	Ceremony   string          `json:"ceremony"`
	Credential json.RawMessage `json:"credential"`
}

type passkeyOptionsResponse struct {
	Ceremony  string          `json:"ceremony"`
	Options   json.RawMessage `json:"options"`
	ExpiresIn int             `json:"expires_in"`
}

type challengeResponse struct {
	Status    string `json:"status"`
	Challenge string `json:"challenge"`
	ExpiresIn int    `json:"expires_in"`
	// Proof is set when the user has to prove something besides the password
	// before the factor is set up: enrolment_code.
	Proof string `json:"proof,omitempty"`
	// Code and Passkey say how mfa_required can be answered: with a code of the
	// authenticator app, with a passkey, or either.
	Code    bool `json:"code,omitempty"`
	Passkey bool `json:"passkey,omitempty"`
}

type qrBody struct {
	Size int    `json:"size"`
	Path string `json:"path"`
}

type enrollmentResponse struct {
	// Secret is the key for typing it into an app, URI the otpauth URI, QR the
	// code to draw: a square of size units, and the path of its dark modules.
	Secret string `json:"secret"`
	URI    string `json:"uri"`
	QR     qrBody `json:"qr"`
}

type sessionResponse struct {
	Status string `json:"status"`
	Realm  string `json:"realm"`
	// Name is how the page greets the user: the name, else the login.
	Name  string `json:"name"`
	Login string `json:"login"`
	// CSRFToken goes in the header X-CSRF-Token of every request that changes
	// something.
	CSRFToken string `json:"csrf_token"`
	// ExpiresAt is when the session ends if it is not used before, and EndsAt
	// when it ends at the latest.
	ExpiresAt string `json:"expires_at"`
	EndsAt    string `json:"ends_at"`
	// RecoveryCodes are the recovery codes of a user who set up the first factor
	// with this sign-in. They are shown once.
	RecoveryCodes []string `json:"recovery_codes,omitempty"`
}

// headers is set on every answer. The answers are about one person and are never
// stored.
func headers(w http.ResponseWriter) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
}

func fail(w http.ResponseWriter, status int, code string) {
	reply(w, status, map[string]string{"error": code})
}

func reply(w http.ResponseWriter, status int, body any) {
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(body)
}

// begin starts every request that has a body and no session yet: the page that
// sends it has to be a page of Tugra (a sign-in that another site could start
// would sign the administrator in to an account of the attacker), and the body
// has to be JSON, which no form of another site can send.
func begin[T any](e *Endpoint, w http.ResponseWriter, r *http.Request) (T, bool) {
	var req T
	headers(w)
	if !e.o.Sessions.SameOrigin(r) {
		fail(w, http.StatusForbidden, "csrf_failed")
		return req, false
	}
	if mediaType, _, err := mime.ParseMediaType(r.Header.Get("Content-Type")); err != nil || mediaType != "application/json" {
		fail(w, http.StatusBadRequest, "invalid_request")
		return req, false
	}
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxRequest))
	if err := decoder.Decode(&req); err != nil {
		fail(w, http.StatusBadRequest, "invalid_request")
		return req, false
	}
	if _, err := decoder.Token(); !errors.Is(err, io.EOF) {
		fail(w, http.StatusBadRequest, "invalid_request")
		return req, false
	}
	return req, true
}

// realm returns the realm of the request and whether it exists. Nothing tells
// an unknown realm from a wrong password: the caller answers both the same.
func (e *Endpoint) realm(ctx context.Context, name string) (string, bool, error) {
	if name == "" {
		name = directory.SystemTenant
	}
	_, err := directory.GetTenant(ctx, e.o.Pool, name)
	if errors.Is(err, directory.ErrNotFound) {
		return name, false, nil
	}
	return name, err == nil, err
}

// SignIn checks the login and the password. It answers with a session, or with
// the second step.
func (e *Endpoint) SignIn(w http.ResponseWriter, r *http.Request) {
	req, ok := begin[signInRequest](e, w, r)
	if !ok {
		return
	}
	if !signin.ValidLogin(req.Login) || !signin.ValidPassword(req.Password) {
		fail(w, http.StatusBadRequest, "invalid_request")
		return
	}
	realm, known, err := e.realm(r.Context(), req.Realm)
	if err != nil {
		e.serverError(w, "cannot read the realm", realm, err)
		return
	}
	var user directory.User
	if known {
		user, err = e.o.Authenticator.Authenticate(r.Context(), realm, req.Login, req.Password, e.o.ClientIP.Addr(r))
	} else {
		// The answer and the time of a wrong password, and the attempt counts.
		err = e.o.Authenticator.Reject(r.Context(), req.Password, e.o.ClientIP.Addr(r))
	}
	var limited *ratelimit.LimitedError
	switch {
	case errors.As(err, &limited):
		w.Header().Set("Retry-After", strconv.Itoa(limited.Seconds()))
		// The start of a lockout is in the log, and not each refusal after it.
		if limited.Started {
			e.failure(r, realm, "rate_limited")
		}
		fail(w, http.StatusTooManyRequests, "too_many_attempts")
		return
	case errors.Is(err, signin.ErrBadCredentials):
		if known {
			e.failure(r, realm, "invalid_credentials")
		}
		fail(w, http.StatusUnauthorized, "invalid_credentials")
		return
	case err != nil:
		e.serverError(w, "cannot check the credentials", realm, err)
		return
	}
	// The password is right. A user who may not use the panel gets the answer of
	// a wrong password, so that nobody learns who administers what.
	qualified, err := e.qualified(r.Context(), realm, user.ID)
	if err != nil {
		e.serverError(w, "cannot read the access of a user", realm, err)
		return
	}
	if !qualified {
		e.failure(r, realm, "no_access")
		fail(w, http.StatusUnauthorized, "invalid_credentials")
		return
	}
	step, err := signin.NextStep(r.Context(), e.o.Pool, e.o.Factors, e.o.Passkeys, realm, user.ID)
	if err != nil {
		e.serverError(w, "cannot read the second factor", realm, err)
		return
	}
	if !step.Needed() {
		e.start(w, r, realm, user.ID, user.SessionEpoch, session.Password, nil)
		return
	}
	kind, ttl := kindVerify, verifyTTL
	answer := challengeResponse{Status: statusMFARequired, Code: step.Code, Passkey: step.Passkey}
	if step.Enrol {
		kind, ttl = kindEnroll, enrollTTL
		answer = challengeResponse{Status: statusMFAEnrollmentRequired, Proof: "enrolment_code"}
	}
	// One open challenge per user, so that repeated sign-ins leave nothing behind.
	value, err := e.o.Challenges.Issue(r.Context(), onetime.Params{
		Tenant: realm, Purpose: directory.PurposePanelMFA, Subject: directory.UUIDString(user.ID), TTL: ttl, Data: []byte(`{"kind":"` + kind + `","epoch":` + strconv.FormatInt(user.SessionEpoch, 10) + `}`), Replace: true,
	})
	if err != nil {
		e.serverError(w, "cannot issue a challenge", realm, err)
		return
	}
	answer.Challenge, answer.ExpiresIn = value, int(ttl.Seconds())
	reply(w, http.StatusOK, answer)
}

// qualified reports whether the user may use the panel now.
func (e *Endpoint) qualified(ctx context.Context, realm string, user pgtype.UUID) (bool, error) {
	access, err := directory.UserAccess(ctx, e.o.Pool, realm, user)
	if errors.Is(err, directory.ErrNotFound) {
		return false, nil
	}
	return err == nil && panelsession.Qualifies(realm, access), err
}

// start opens the session and answers with it.
func (e *Endpoint) start(w http.ResponseWriter, r *http.Request, realm string, user pgtype.UUID, epoch int64, amr, codes []string) {
	qualified, err := e.qualified(r.Context(), realm, user)
	var sess panelsession.Session
	if err == nil && qualified {
		sess, err = e.o.Sessions.Start(r.Context(), w, r, realm, user, epoch, amr)
	}
	if err == nil && !qualified || errors.Is(err, directory.ErrNotFound) { // suspended or changed in the meantime
		e.failure(r, realm, "no_access")
		fail(w, http.StatusUnauthorized, "invalid_credentials")
		return
	}
	if err != nil {
		e.serverError(w, "cannot start the panel session", realm, err)
		return
	}
	subject := sess.Subject()
	e.o.Audit.Record(r.Context(), audit.Event{
		Tenant: realm, Action: panelsession.ActionSignIn, Outcome: audit.Success,
		Actor:   audit.Actor{Type: audit.User, ID: subject, Realm: realm},
		Target:  audit.Target{Type: "panel_session", ID: directory.UUIDString(sess.ID)},
		Details: map[string]any{"amr": amr},
	})
	e.answer(w, r, sess, http.StatusOK, codes)
}

// answer writes the session for the page.
func (e *Endpoint) answer(w http.ResponseWriter, r *http.Request, sess panelsession.Session, status int, codes []string) {
	user, err := directory.GetUser(r.Context(), e.o.Pool, sess.Realm, sess.UserID)
	if err != nil {
		e.serverError(w, "cannot read the user of a session", sess.Realm, err)
		return
	}
	name := user.Name
	if name == "" {
		name = signin.Account(user)
	}
	reply(w, status, sessionResponse{
		Status: statusAuthenticated, Realm: sess.Realm, Name: name, Login: signin.Account(user),
		CSRFToken: e.o.Sessions.CSRFToken(sess),
		ExpiresAt: sess.EndsAt().UTC().Format(time.RFC3339), EndsAt: sess.CreatedAt.Add(panelsession.MaxLifetime).UTC().Format(time.RFC3339),
		RecoveryCodes: codes,
	})
}

// Session tells the page who is signed in, so that a reload keeps the session.
// It is the only place where a page learns its CSRF token again.
func (e *Endpoint) Session(w http.ResponseWriter, r *http.Request) {
	headers(w)
	sess, err := e.o.Sessions.Resolve(r.Context(), r)
	if err == nil {
		err = e.o.Sessions.Verify(r, sess)
	}
	switch {
	case errors.Is(err, panelsession.ErrNoSession):
		e.o.Sessions.Forget(w)
		fail(w, http.StatusUnauthorized, "invalid_session")
	case errors.Is(err, panelsession.ErrCSRF):
		fail(w, http.StatusForbidden, "csrf_failed")
	case err != nil:
		e.serverError(w, "cannot read the panel session", "", err)
	default:
		e.answer(w, r, sess, http.StatusOK, nil)
	}
}

// SignOut ends the session and tells the browser to forget the cookie. Without a
// session there is nothing to end, and the answer is the same.
func (e *Endpoint) SignOut(w http.ResponseWriter, r *http.Request) {
	headers(w)
	sess, err := e.o.Sessions.Resolve(r.Context(), r)
	if errors.Is(err, panelsession.ErrNoSession) {
		e.o.Sessions.Forget(w)
		w.WriteHeader(http.StatusNoContent)
		return
	}
	if err == nil {
		err = e.o.Sessions.Verify(r, sess)
	}
	if errors.Is(err, panelsession.ErrCSRF) {
		fail(w, http.StatusForbidden, "csrf_failed")
		return
	}
	var ended bool
	if err == nil {
		ended, err = e.o.Sessions.End(r.Context(), sess)
	}
	if err != nil {
		e.serverError(w, "cannot end the panel session", sess.Realm, err)
		return
	}
	e.o.Sessions.Forget(w)
	if ended {
		e.o.Audit.Record(r.Context(), audit.Event{
			Tenant: sess.Realm, Action: panelsession.ActionSignOut, Outcome: audit.Success,
			Actor:  audit.Actor{Type: audit.User, ID: sess.Subject(), Realm: sess.Realm},
			Target: audit.Target{Type: "panel_session", ID: directory.UUIDString(sess.ID)},
		})
	}
	w.WriteHeader(http.StatusNoContent)
}

// open returns the user of the challenge of the request, without using it up. It
// answers and returns false unless the challenge works and has the kind. Every
// reason gives the same answer.
func (e *Endpoint) open(w http.ResponseWriter, r *http.Request, req challengeRequest, kind string) (realm string, user pgtype.UUID, ok bool) {
	if req.Challenge == "" {
		fail(w, http.StatusBadRequest, "invalid_request")
		return "", user, false
	}
	// Before anything is looked up: guesses of a challenge cost one row each.
	var attempt *ratelimit.Attempt
	if e.o.Limiter != nil {
		var err error
		attempt, err = e.o.Limiter.Allow(r.Context(), ratelimit.PanelChallenge, directory.SystemTenant, ratelimit.Subjects{Source: e.o.ClientIP.Addr(r)})
		var limited *ratelimit.LimitedError
		switch {
		case errors.As(err, &limited):
			w.Header().Set("Retry-After", strconv.Itoa(limited.Seconds()))
			// The start of the lockout is in the log of the realm, if there is one.
			if name, known, err := e.realm(r.Context(), req.Realm); limited.Started && err == nil && known {
				e.failure(r, name, "rate_limited")
			}
			fail(w, http.StatusTooManyRequests, "too_many_attempts")
			return "", user, false
		case err != nil:
			e.serverError(w, "cannot count the attempt", req.Realm, err)
			return "", user, false
		}
	}
	realm, known, err := e.realm(r.Context(), req.Realm)
	if err != nil {
		e.serverError(w, "cannot read the realm", realm, err)
		return "", user, false
	}
	if !known {
		fail(w, http.StatusBadRequest, "invalid_challenge")
		return "", user, false
	}
	pending, err := e.o.Challenges.Peek(r.Context(), realm, directory.PurposePanelMFA, req.Challenge)
	var data struct {
		Kind string `json:"kind"`
	}
	switch {
	case errors.Is(err, onetime.ErrInvalid):
	case err != nil:
		e.serverError(w, "cannot read a challenge", realm, err)
		return "", user, false
	case json.Unmarshal(pending.Data, &data) != nil || user.Scan(pending.Subject) != nil || data.Kind != kind:
		err = onetime.ErrInvalid
	}
	if err != nil {
		e.failure(r, realm, "invalid_challenge")
		fail(w, http.StatusBadRequest, "invalid_challenge")
		return "", user, false
	}
	// A right challenge is no guess: it gives its attempt back.
	if attempt != nil {
		if err := attempt.Succeeded(r.Context()); err != nil {
			e.o.Logger.Error("cannot give an attempt back", "tenant", logsafe.Clean(realm), "error", err.Error())
		}
	}
	return realm, user, true
}

// finish uses up the challenge and starts the session.
func (e *Endpoint) finish(w http.ResponseWriter, r *http.Request, realm string, user pgtype.UUID, challenge string, amr, codes []string) {
	used, err := e.o.Challenges.Consume(r.Context(), realm, directory.PurposePanelMFA, challenge)
	var data struct {
		Epoch int64 `json:"epoch"`
	}
	if err == nil {
		err = json.Unmarshal(used.Data, &data)
	}
	if err != nil {
		// Used by a request that came first.
		e.failure(r, realm, "invalid_challenge")
		fail(w, http.StatusBadRequest, "invalid_challenge")
		return
	}
	e.start(w, r, realm, user, data.Epoch, amr, codes)
}

// MFA finishes a sign-in that answered mfa_required.
func (e *Endpoint) MFA(w http.ResponseWriter, r *http.Request) {
	req, ok := begin[challengeRequest](e, w, r)
	if !ok {
		return
	}
	realm, user, ok := e.open(w, r, req, kindVerify)
	if !ok {
		return
	}
	// A passkey answers in place of a code.
	if req.Passkey != nil {
		e.mfaWithPasskey(w, r, realm, user, req)
		return
	}
	if !codeGiven(w, req.Code) {
		return
	}
	// A wrong code leaves the challenge as it is, and counts against the limit
	// of the user.
	if err := e.o.Factors.Verify(r.Context(), realm, user, req.Code); err != nil {
		e.codeRefused(w, r, realm, "user.mfa_verify", user, err)
		return
	}
	e.finish(w, r, realm, user, req.Challenge, session.PasswordAndTOTP, nil)
}

// MFAPasskeyOptions starts the answer of a passkey to a challenge that answered
// mfa_required.
func (e *Endpoint) MFAPasskeyOptions(w http.ResponseWriter, r *http.Request) {
	req, ok := begin[challengeRequest](e, w, r)
	if !ok {
		return
	}
	realm, user, ok := e.open(w, r, req, kindVerify)
	if !ok || !e.passkeyAllowed(w, r, realm, ratelimit.PasskeyStart) {
		return
	}
	options, ceremony, err := e.o.Passkeys.BeginAssertion(r.Context(), realm, user)
	switch {
	case errors.Is(err, passkey.ErrNoUser):
		fail(w, http.StatusConflict, "mfa_not_enrolled")
	case err != nil:
		e.serverError(w, "cannot start a passkey assertion", realm, err)
	default:
		reply(w, http.StatusOK, passkeyOptionsResponse{Ceremony: ceremony, Options: options, ExpiresIn: int(passkey.CeremonyTTL.Seconds())})
	}
}

// passkeyAllowed answers and returns false if there are no passkeys, or the
// address has started or answered too many ceremonies.
func (e *Endpoint) passkeyAllowed(w http.ResponseWriter, r *http.Request, realm string, purpose ratelimit.Purpose) bool {
	if e.o.Passkeys == nil {
		fail(w, http.StatusNotFound, "not_found")
		return false
	}
	if e.o.Limiter == nil {
		return true
	}
	var address netip.Addr
	if e.o.ClientIP != nil {
		address = e.o.ClientIP.Addr(r)
	}
	_, err := e.o.Limiter.Allow(r.Context(), purpose, realm, ratelimit.Subjects{Source: address})
	var limited *ratelimit.LimitedError
	switch {
	case errors.As(err, &limited):
		w.Header().Set("Retry-After", strconv.Itoa(limited.Seconds()))
		fail(w, http.StatusTooManyRequests, "too_many_attempts")
	case err != nil:
		e.serverError(w, "cannot count the attempt", realm, err)
	}
	return err == nil
}

// mfaWithPasskey finishes a challenge with a passkey in place of a code.
func (e *Endpoint) mfaWithPasskey(w http.ResponseWriter, r *http.Request, realm string, user pgtype.UUID, req challengeRequest) {
	if req.Passkey.Ceremony == "" || len(req.Passkey.Credential) == 0 {
		fail(w, http.StatusBadRequest, "invalid_request")
		return
	}
	if !e.passkeyAllowed(w, r, realm, ratelimit.PasskeyFinish) {
		return
	}
	got, err := e.o.Passkeys.FinishAssertion(r.Context(), realm, user, req.Passkey.Ceremony, req.Passkey.Credential)
	subject := directory.UUIDString(user)
	event := audit.Event{
		Tenant: realm, Action: "passkey.sign_in", Outcome: audit.Success,
		Actor:   audit.Actor{Type: audit.User, ID: subject, Realm: realm},
		Target:  audit.Target{Type: "user", ID: subject},
		Details: map[string]any{"via": "panel"},
	}
	switch {
	case errors.Is(err, passkey.ErrCloned), errors.Is(err, passkey.ErrAssertion):
		reason := "invalid_assertion"
		if errors.Is(err, passkey.ErrCloned) {
			reason = "cloned"
			e.o.Logger.Warn("passkey counter went back; the passkey may be cloned", "tenant", logsafe.Clean(realm), "user", subject)
		}
		event.Outcome, event.Details["reason"] = audit.Failure, reason
		e.o.Audit.Record(r.Context(), event)
		fail(w, http.StatusUnauthorized, "invalid_passkey")
		return
	case err != nil:
		e.serverError(w, "cannot check a passkey", realm, err)
		return
	}
	event.Target = audit.Target{Type: "passkey", ID: directory.UUIDString(got.Passkey)}
	event.Details["user_verified"] = got.UserVerified
	e.o.Audit.Record(r.Context(), event)
	e.finish(w, r, realm, user, req.Challenge, session.PasskeyAMR("pwd", got.BackedUp, got.UserVerified), nil)
}

// MFAEnroll starts the set-up of a factor in a sign-in that answered
// mfa_enrollment_required. It can be repeated: each answer has a new secret and
// ends the one before, as long as no code was confirmed.
func (e *Endpoint) MFAEnroll(w http.ResponseWriter, r *http.Request) {
	req, ok := begin[challengeRequest](e, w, r)
	if !ok {
		return
	}
	realm, user, ok := e.open(w, r, req, kindEnroll)
	if !ok || !e.proved(w, r, realm, user, req) {
		return
	}
	account, err := directory.GetUser(r.Context(), e.o.Pool, realm, user)
	var enrolment totp.Enrolment
	if err == nil {
		enrolment, err = e.o.Factors.Enroll(r.Context(), realm, user, signin.Label(r.Context(), e.o.Pool, realm), signin.Account(account))
	}
	switch {
	case errors.Is(err, totp.ErrEnrolled), errors.Is(err, totp.ErrNoUser), errors.Is(err, directory.ErrNotFound):
		fail(w, http.StatusConflict, "mfa_already_enrolled")
		return
	case err != nil:
		e.serverError(w, "cannot start an enrolment", realm, err)
		return
	}
	size, path, ok := page.QRPath(enrolment.URI)
	if !ok {
		e.serverError(w, "cannot make the QR code of a second factor", realm, errors.New("the text is too long"))
		return
	}
	reply(w, http.StatusOK, enrollmentResponse{Secret: enrolment.Secret, URI: enrolment.URI, QR: qrBody{Size: size, Path: path}})
}

// MFAConfirm confirms the new factor with a code of it and, as the code proves
// the factor, finishes the sign-in.
func (e *Endpoint) MFAConfirm(w http.ResponseWriter, r *http.Request) {
	req, ok := begin[challengeRequest](e, w, r)
	if !ok {
		return
	}
	realm, user, ok := e.open(w, r, req, kindEnroll)
	if !ok || !e.proved(w, r, realm, user, req) || !codeGiven(w, req.Code) {
		return
	}
	switch err := e.o.Factors.Confirm(r.Context(), realm, user, req.Code); {
	case err == nil:
		subject := directory.UUIDString(user)
		e.o.Audit.Record(r.Context(), audit.Event{
			Tenant: realm, Action: "user.mfa_enroll", Outcome: audit.Success,
			Actor: audit.Actor{Type: audit.User, ID: subject, Realm: realm}, Target: audit.Target{Type: "user", ID: subject},
			Details: map[string]any{"via": "panel"},
		})
	case errors.Is(err, totp.ErrNoFactor):
		fail(w, http.StatusConflict, "mfa_not_enrolled")
		return
	case errors.Is(err, totp.ErrEnrolled):
		fail(w, http.StatusConflict, "mfa_already_enrolled")
		return
	default:
		e.codeRefused(w, r, realm, "user.mfa_enroll", user, err)
		return
	}
	e.usedUp(r, realm, user)
	// The recovery codes of the new factor are shown once, with the session. The
	// factor stands without them: a user who gets none can make them later.
	codes, err := e.o.Factors.NewRecoveryCodes(r.Context(), realm, user)
	if err != nil {
		e.o.Logger.Error("cannot make recovery codes", "tenant", logsafe.Clean(realm), "error", err.Error())
	}
	e.finish(w, r, realm, user, req.Challenge, session.PasswordAndTOTP, codes)
}

func codeGiven(w http.ResponseWriter, code string) bool {
	if code == "" {
		fail(w, http.StatusBadRequest, "invalid_request")
		return false
	}
	return true
}

// codeRefused answers an error of a check of a code. A wrong code and a limit
// are in the audit log with the user, who is known by now: the password was
// right.
func (e *Endpoint) codeRefused(w http.ResponseWriter, r *http.Request, realm, action string, user pgtype.UUID, err error) {
	subject := directory.UUIDString(user)
	failure := func(reason string) {
		e.o.Audit.Record(r.Context(), audit.Event{
			Tenant: realm, Action: action, Outcome: audit.Failure,
			Actor: audit.Actor{Type: audit.User, ID: subject, Realm: realm}, Target: audit.Target{Type: "user", ID: subject},
			Details: map[string]any{"via": "panel", "reason": reason},
		})
	}
	var limited *ratelimit.LimitedError
	switch {
	case errors.As(err, &limited):
		w.Header().Set("Retry-After", strconv.Itoa(limited.Seconds()))
		failure("rate_limited")
		fail(w, http.StatusTooManyRequests, "too_many_attempts")
	case errors.Is(err, totp.ErrInvalidCode):
		failure("invalid_code")
		fail(w, http.StatusUnauthorized, "invalid_code")
	case errors.Is(err, totp.ErrNoFactor):
		fail(w, http.StatusConflict, "mfa_not_enrolled")
	default:
		e.serverError(w, "cannot check a code", realm, err)
	}
}

// failure records a sign-in that did not work. The login that was typed is not
// stored, as it may be a password in the wrong field. The reason is the same
// for an account that exists and one that does not.
func (e *Endpoint) failure(r *http.Request, realm, reason string) {
	if realm == "" {
		realm = directory.SystemTenant
	}
	e.o.Audit.RecordAnonymousFailure(r.Context(), e.o.ClientIP.Addr(r), audit.Event{
		Tenant: realm, Action: panelsession.ActionSignIn, Outcome: audit.Failure,
		Actor:   audit.Actor{Type: audit.Anonymous, Realm: realm},
		Target:  audit.Target{Type: "tenant", ID: realm},
		Details: map[string]any{"reason": reason},
	})
}

func (e *Endpoint) serverError(w http.ResponseWriter, message, realm string, err error) {
	e.o.Logger.Error(message, "tenant", logsafe.Clean(realm), "error", err.Error())
	fail(w, http.StatusInternalServerError, "server_error")
}
