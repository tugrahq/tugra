package signin

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"strconv"
	"time"

	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/tugrahq/tugra/internal/audit"
	"github.com/tugrahq/tugra/internal/directory"
	"github.com/tugrahq/tugra/internal/logsafe"
	"github.com/tugrahq/tugra/internal/onetime"
	"github.com/tugrahq/tugra/internal/ratelimit"
	"github.com/tugrahq/tugra/internal/session"
	"github.com/tugrahq/tugra/internal/token"
	"github.com/tugrahq/tugra/internal/totp"
)

// Paths of the second factor below an issuer.
const (
	// MFAPath finishes a sign-in that answered mfa_required.
	MFAPath = "/sign-in/mfa"
	// MFAEnrollPath and MFAConfirmPath set up a factor in a sign-in that
	// answered mfa_enrollment_required.
	MFAEnrollPath  = "/sign-in/mfa/enroll"
	MFAConfirmPath = "/sign-in/mfa/confirm"
	// MFAPasskeyPath starts the answer of a passkey to a challenge that has
	// "passkey": true.
	MFAPasskeyPath = "/sign-in/mfa/passkey"
	// The paths below are for a user who is signed in already.
	SelfEnrollPath  = "/mfa/enroll"
	SelfConfirmPath = "/mfa/confirm"
	SelfRemovePath  = "/mfa/remove"
	// SelfRecoveryPath makes new recovery codes.
	SelfRecoveryPath = "/mfa/recovery-codes"
)

// The statuses of a sign-in that is not finished.
const (
	statusMFARequired           = "mfa_required"
	statusMFAEnrollmentRequired = "mfa_enrollment_required"
)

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

// challenge is what a challenge is bound to, besides the tenant and the user,
// which are the tenant and the subject of the one-time token. The audience is
// the one that the request named, checked again when the sign-in ends.
type challenge struct {
	Kind     string `json:"kind"`
	Client   string `json:"client"`
	Audience string `json:"audience"`
	// IDP is google or apple for a challenge of a native sign-in: the session
	// that it ends with is federated, not a password one.
	IDP string `json:"idp,omitempty"`
	// Prior is the amr of a passkey sign-in that did not check the user: the
	// second step follows it, in place of a password.
	Prior []string `json:"prior,omitempty"`
	// Epoch is the SessionEpoch of the user when the password was right.
	Epoch int64 `json:"epoch,omitempty"`
}

type challengeResponse struct {
	Status    string `json:"status"`
	Challenge string `json:"challenge"`
	ExpiresIn int    `json:"expires_in"`
	// Proof is set when the user has to prove something besides the password
	// before the factor is set up: enrolment_code.
	Proof string `json:"proof,omitempty"`
	// Passkey says that the user may answer with a passkey, see
	// MFAPasskeyOptionsPath.
	Passkey bool `json:"passkey,omitempty"`
}

// recoveryCodesBody is the answer that carries new recovery codes. They are
// shown once: Tugra keeps only keyed hashes.
type recoveryCodesBody struct {
	RecoveryCodes []string `json:"recovery_codes"`
}

type enrollmentResponse struct {
	// Secret is the key for typing it into an app, URI the otpauth URI for a QR
	// code. Neither is kept anywhere that can be read back.
	Secret string `json:"secret"`
	URI    string `json:"uri"`
}

type challengeRequest struct {
	Challenge string `json:"challenge"`
	Code      string `json:"code"`
	// RecoveryCode is a recovery code, in place of Code, for a user who cannot
	// get a code of the app.
	RecoveryCode string `json:"recovery_code"`
	// EnrolmentCode is the one-time code that sets up the first factor under the
	// required policy.
	EnrolmentCode string `json:"enrolment_code"`
	// Passkey is the answer of a passkey to the ceremony that
	// MFAPasskeyOptions started, in place of Code.
	Passkey *passkeyAnswer `json:"passkey"`
	// IP and UserAgent are the address and the User-Agent header of the end user,
	// as for the sign-in. They are optional, and are used to notice a sign-in from
	// a network or browser that the user has not used before.
	IP        string `json:"ip"`
	UserAgent string `json:"user_agent"`
}

func (r challengeRequest) clientHint() (string, string) { return r.IP, r.UserAgent }

// selfRequest is a request of a user who is signed in. Like change-password
// it carries the login and password, and the id of an open session of the same
// user and client.
type selfRequest struct {
	Login     string `json:"login"`
	Password  string `json:"password"`
	SessionID string `json:"session_id"`
	Code      string `json:"code"`
	IP        string `json:"ip"`
	// EnrolmentCode is the one-time code that sets up the first factor under the
	// required policy.
	EnrolmentCode string `json:"enrolment_code"`
	// RecoveryCodes asks confirm to make the recovery codes and answer with
	// them. Without it confirm answers 204 and makes none, as it always did.
	RecoveryCodes bool `json:"recovery_codes"`
}

// challenged answers a sign-in whose password was right but that needs a
// second step, and returns true. It returns false if the user needs none.
func (e *Endpoint) challenged(w http.ResponseWriter, r *http.Request, tenant string, client directory.Client, user directory.User, audience, idp string) bool {
	return e.challengedAfter(w, r, tenant, client, user, audience, idp, nil)
}

// challengedAfter is challenged for a user who signed in with a passkey that
// did not check the user (prior is its amr), or with a password (prior is nil).
// A passkey is a second factor after a password, but not after a passkey.
func (e *Endpoint) challengedAfter(w http.ResponseWriter, r *http.Request, tenant string, client directory.Client, user directory.User, audience, idp string, prior []string) bool {
	// A passkey does not answer for another passkey.
	passkeys := e.passkeys
	if prior != nil {
		passkeys = nil
	}
	step, err := NextStep(r.Context(), e.pool, e.factors, passkeys, tenant, user.ID)
	if err != nil {
		e.serverError(w, "cannot read the second factor", tenant, err)
		return true
	}
	if !step.Needed() {
		return false
	}
	kind, status, ttl, proof := kindVerify, statusMFARequired, verifyTTL, ""
	if step.Enrol {
		kind, status, ttl, proof = kindEnroll, statusMFAEnrollmentRequired, enrollTTL, proofEnrolmentCode
	}
	data, _ := json.Marshal(challenge{Kind: kind, Client: client.ID, Audience: audience, IDP: idp, Prior: prior, Epoch: user.SessionEpoch})
	// Replace: one open challenge per user, so that repeated sign-ins leave
	// nothing behind.
	value, err := e.challenges.Issue(r.Context(), onetime.Params{
		Tenant: tenant, Purpose: directory.PurposeMFAChallenge, Subject: directory.UUIDString(user.ID), TTL: ttl, Data: data, Replace: true,
	})
	if err != nil {
		e.serverError(w, "cannot issue a challenge", tenant, err)
		return true
	}
	reply(w, http.StatusOK, challengeResponse{Status: status, Challenge: value, ExpiresIn: int(ttl.Seconds()), Proof: proof, Passkey: step.Passkey})
	return true
}

// open returns what the challenge of the request is bound to, without using it
// up. It answers and returns false unless the challenge works for this client
// and has the kind. Every reason gives the same answer.
func (e *Endpoint) open(w http.ResponseWriter, r *http.Request, tenant string, client directory.Client, value, kind string) (challenge, pgtype.UUID, bool) {
	if value == "" {
		fail(w, http.StatusBadRequest, "invalid_request", "challenge is required")
		return challenge{}, pgtype.UUID{}, false
	}
	pending, err := e.challenges.Peek(r.Context(), tenant, directory.PurposeMFAChallenge, value)
	var data challenge
	var user pgtype.UUID
	switch {
	case errors.Is(err, onetime.ErrInvalid):
	case err != nil:
		e.serverError(w, "cannot read a challenge", tenant, err)
		return challenge{}, user, false
	case json.Unmarshal(pending.Data, &data) != nil || user.Scan(pending.Subject) != nil,
		data.Kind != kind || data.Client != client.ID:
		err = onetime.ErrInvalid
	}
	if err != nil {
		e.recordFailure(r, tenant, "user.sign_in", client, "invalid_challenge")
		fail(w, http.StatusBadRequest, "invalid_challenge", "the challenge is unknown, expired, used or not for this client")
		return challenge{}, user, false
	}
	return data, user, true
}

// finish uses up the challenge and starts the session. The audience is checked
// again, as the client may have changed since the password was.
func (e *Endpoint) finish(w http.ResponseWriter, r *http.Request, tenant, issuerURL string, client directory.Client, user pgtype.UUID, value string, data challenge, recoveryCodes []string) {
	amr := session.PasswordAndTOTP
	switch {
	case data.Prior != nil:
		amr = append(slices.Clone(data.Prior), "otp", "mfa")
	case data.IDP != "":
		amr = session.FederatedAndTOTP
	}
	e.finishWith(w, r, tenant, issuerURL, client, user, value, data, recoveryCodes, amr)
}

// finishWith is finish for a sign-in whose methods are amr.
func (e *Endpoint) finishWith(w http.ResponseWriter, r *http.Request, tenant, issuerURL string, client directory.Client, user pgtype.UUID, value string, data challenge, recoveryCodes, amr []string) {
	audience, err := client.AudienceFor(data.Audience)
	if err == nil {
		_, err = e.challenges.Consume(r.Context(), tenant, directory.PurposeMFAChallenge, value)
	}
	if err != nil { // used meanwhile, or the client lost the audience
		e.recordFailure(r, tenant, "user.sign_in", client, "invalid_challenge")
		fail(w, http.StatusBadRequest, "invalid_challenge", "the challenge is unknown, expired, used or not for this client")
		return
	}
	tokens, err := e.sessions.StartFederated(r.Context(), tenant, issuerURL, directory.User{ID: user, SessionEpoch: data.Epoch}, client, audience, amr, data.IDP)
	if errors.Is(err, directory.ErrNotFound) { // suspended in the meantime
		e.recordFailure(r, tenant, "user.sign_in", client, "invalid_challenge")
		fail(w, http.StatusBadRequest, "invalid_challenge", "the challenge is unknown, expired, used or not for this client")
		return
	}
	if err != nil {
		e.serverError(w, "cannot start the session", tenant, err)
		return
	}
	subject := directory.UUIDString(user)
	e.record(r, tenant, "user.sign_in", audit.Success, audit.Actor{Type: audit.User, ID: subject, Realm: tenant},
		audit.Target{Type: "user", ID: subject}, signInDetails(client, audience, amr, data.IDP))
	reply(w, http.StatusOK, signInResponse{
		Status: "authenticated", AccessToken: tokens.Access, RefreshToken: tokens.Refresh,
		TokenType: "Bearer", ExpiresIn: int(token.AccessLifetime.Seconds()), RecoveryCodes: recoveryCodes,
	})
}

// MFA finishes a sign-in that answered mfa_required: it checks the code and
// answers with the tokens.
func (e *Endpoint) MFA(w http.ResponseWriter, r *http.Request, tenant, issuerURL string) {
	client, req, ok := begin[challengeRequest](e, w, r, tenant)
	if !ok {
		return
	}
	data, user, ok := e.open(w, r, tenant, client, req.Challenge, kindVerify)
	if !ok {
		return
	}
	// A passkey answers in place of a code.
	if req.Passkey != nil {
		e.mfaWithPasskey(w, r, tenant, issuerURL, client, user, req, data)
		return
	}
	// The second factor of the challenge: the code of the app, or a recovery code.
	code, ok := e.factorInput(w, req)
	if !ok {
		return
	}
	// A wrong code leaves the challenge as it is, and counts against the limit
	// of the user.
	if err := e.factors.Verify(r.Context(), tenant, user, code); err != nil {
		e.codeRefused(w, r, tenant, "user.mfa_verify", client, user, err)
		return
	}
	e.finish(w, r, tenant, issuerURL, client, user, req.Challenge, data, nil)
}

// factorInput returns what the user typed as the second factor of a challenge:
// code or recovery_code, not both. It answers and returns false if there is none.
func (e *Endpoint) factorInput(w http.ResponseWriter, req challengeRequest) (string, bool) {
	if req.Code != "" && req.RecoveryCode != "" {
		fail(w, http.StatusBadRequest, "invalid_request", "send code or recovery_code, not both")
		return "", false
	}
	if req.RecoveryCode != "" {
		return req.RecoveryCode, true
	}
	return req.Code, e.codeGiven(w, req.Code)
}

// MFAEnroll starts the setup of a factor in a sign-in that answered
// mfa_enrollment_required. It can be repeated: each answer has a new secret and
// ends the one before, as long as no code was confirmed.
func (e *Endpoint) MFAEnroll(w http.ResponseWriter, r *http.Request, tenant, _ string) {
	client, req, ok := begin[challengeRequest](e, w, r, tenant)
	if !ok {
		return
	}
	_, user, ok := e.open(w, r, tenant, client, req.Challenge, kindEnroll)
	if !ok || !e.proved(w, r, tenant, "user.mfa_enroll", client, user, challengeBinding(req.Challenge), req.EnrolmentCode) {
		return
	}
	e.enroll(w, r, tenant, client, user)
}

// MFAConfirm confirms the new factor with a code of it and, as the code proves
// the factor, finishes the sign-in with the tokens.
func (e *Endpoint) MFAConfirm(w http.ResponseWriter, r *http.Request, tenant, issuerURL string) {
	client, req, ok := begin[challengeRequest](e, w, r, tenant)
	if !ok {
		return
	}
	data, user, ok := e.open(w, r, tenant, client, req.Challenge, kindEnroll)
	if !ok || !e.proved(w, r, tenant, "user.mfa_enroll", client, user, challengeBinding(req.Challenge), req.EnrolmentCode) || !e.codeGiven(w, req.Code) {
		return
	}
	if !e.confirm(w, r, tenant, client, user, req.Code, "challenge") {
		return
	}
	e.usedUp(r, tenant, user)
	e.finish(w, r, tenant, issuerURL, client, user, req.Challenge, data, e.firstRecoveryCodes(r, tenant, user))
}

// firstRecoveryCodes makes the recovery codes of a user whose factor was just
// confirmed. The factor stands whatever happens here: a user who gets none can
// make them later, so a failure is logged and the answer has none.
func (e *Endpoint) firstRecoveryCodes(r *http.Request, tenant string, user pgtype.UUID) []string {
	codes, err := e.factors.NewRecoveryCodes(r.Context(), tenant, user)
	if err != nil {
		e.logger.Error("cannot make recovery codes", "tenant", logsafe.Clean(tenant), "error", err.Error())
		return nil
	}
	return codes
}

// enroll answers with a new secret for the user.
func (e *Endpoint) enroll(w http.ResponseWriter, r *http.Request, tenant string, client directory.Client, userID pgtype.UUID) {
	user, err := directory.GetUser(r.Context(), e.pool, tenant, userID)
	var enrolment totp.Enrolment
	if err == nil {
		enrolment, err = e.factors.Enroll(r.Context(), tenant, userID, Label(r.Context(), e.pool, tenant), Account(user))
	}
	switch {
	case errors.Is(err, totp.ErrEnrolled), errors.Is(err, totp.ErrNoUser), errors.Is(err, directory.ErrNotFound):
		fail(w, http.StatusConflict, "mfa_already_enrolled", "the user has a second factor already, or is not active")
	case err != nil:
		e.serverError(w, "cannot start an enrolment", tenant, err)
	default:
		reply(w, http.StatusOK, enrollmentResponse{Secret: enrolment.Secret, URI: enrolment.URI})
	}
}

// confirm checks the code of the new factor. It answers and returns false
// unless the factor is confirmed now.
func (e *Endpoint) confirm(w http.ResponseWriter, r *http.Request, tenant string, client directory.Client, user pgtype.UUID, code, via string) bool {
	switch err := e.factors.Confirm(r.Context(), tenant, user, code); {
	case err == nil:
		subject := directory.UUIDString(user)
		e.record(r, tenant, "user.mfa_enroll", audit.Success, audit.Actor{Type: audit.User, ID: subject, Realm: tenant},
			audit.Target{Type: "user", ID: subject}, map[string]any{"client": client.ID, "via": via})
		return true
	case errors.Is(err, totp.ErrNoFactor):
		fail(w, http.StatusConflict, "mfa_not_enrolled", "start the enrollment first")
	case errors.Is(err, totp.ErrEnrolled):
		fail(w, http.StatusConflict, "mfa_already_enrolled", "the user has a second factor already")
	default:
		e.codeRefused(w, r, tenant, "user.mfa_enroll", client, user, err)
	}
	return false
}

// codeGiven answers and returns false if the request has no code.
func (e *Endpoint) codeGiven(w http.ResponseWriter, code string) bool {
	if code == "" {
		fail(w, http.StatusBadRequest, "invalid_request", "code is required")
		return false
	}
	return true
}

// codeRefused answers an error of a check of a code. A wrong code and a limit
// are in the audit log with the user, who is known by now: the password or the
// challenge was right.
func (e *Endpoint) codeRefused(w http.ResponseWriter, r *http.Request, tenant, action string, client directory.Client, user pgtype.UUID, err error) {
	subject := directory.UUIDString(user)
	failure := func(reason string) {
		e.record(r, tenant, action, audit.Failure, audit.Actor{Type: audit.User, ID: subject, Realm: tenant},
			audit.Target{Type: "user", ID: subject}, map[string]any{"client": client.ID, "reason": reason})
	}
	var limited *ratelimit.LimitedError
	switch {
	case errors.As(err, &limited):
		w.Header().Set("Retry-After", strconv.Itoa(limited.Seconds()))
		failure("rate_limited")
		fail(w, http.StatusTooManyRequests, "too_many_attempts", "")
	case errors.Is(err, totp.ErrInvalidCode):
		failure("invalid_code")
		fail(w, http.StatusUnauthorized, "invalid_code", "")
	case errors.Is(err, totp.ErrNoFactor):
		fail(w, http.StatusConflict, "mfa_not_enrolled", "the user has no second factor")
	default:
		e.serverError(w, "cannot check a code", tenant, err)
	}
}

// signedIn checks the login, the password and the session of a request of a
// user who is signed in. The session has to be open and of this user and
// client: a password is not enough to set up or remove a factor, because
// whoever has the password alone could otherwise plant a factor of their own.
// It answers and returns false if one is wrong.
func (e *Endpoint) signedIn(w http.ResponseWriter, r *http.Request, tenant, action string, client directory.Client, req selfRequest) (directory.User, bool) {
	if req.Login == "" || !validPassword(req.Password) || req.SessionID == "" {
		fail(w, http.StatusBadRequest, "invalid_request", "login, password and session_id are required")
		return directory.User{}, false
	}
	user, ok := e.authenticateUser(w, r, client, action, tenant, req.Login, req.Password, req.IP)
	if !ok {
		return directory.User{}, false
	}
	open, err := directory.GetOpenSession(r.Context(), e.pool, tenant, req.SessionID)
	if err == nil && (open.UserID != user.ID || open.ClientID != client.ID) {
		err = directory.ErrNotFound
	}
	if errors.Is(err, directory.ErrNotFound) {
		e.record(r, tenant, action, audit.Failure, audit.Actor{Type: audit.User, ID: user.Subject(), Realm: tenant},
			audit.Target{Type: "user", ID: user.Subject()}, map[string]any{"client": client.ID, "reason": "invalid_session"})
		fail(w, http.StatusUnauthorized, "invalid_session", "the session is not open, or not of this user and client")
		return directory.User{}, false
	}
	if err != nil {
		e.serverError(w, "cannot read the session", tenant, err)
		return directory.User{}, false
	}
	return user, true
}

// policy answers and returns false if the policy of the tenant cannot be read.
func (e *Endpoint) policy(w http.ResponseWriter, r *http.Request, tenant string) (directory.MFAPolicy, bool) {
	policy, err := directory.GetMFAPolicy(r.Context(), e.pool, tenant)
	if err != nil {
		e.serverError(w, "cannot read the second factor policy", tenant, err)
	}
	return policy, err == nil
}

// SelfEnroll starts the setup of a factor of a user who is signed in. It is
// refused while the policy is off.
func (e *Endpoint) SelfEnroll(w http.ResponseWriter, r *http.Request, tenant, _ string) {
	client, req, ok := begin[selfRequest](e, w, r, tenant)
	if !ok {
		return
	}
	user, ok := e.signedIn(w, r, tenant, "user.mfa_enroll", client, req)
	if !ok {
		return
	}
	if policy, ok := e.policy(w, r, tenant); !ok {
		return
	} else if policy == directory.MFAOff {
		fail(w, http.StatusConflict, "mfa_disabled", "the tenant does not offer a second factor")
		return
	}
	if !e.selfProved(w, r, tenant, client, user.ID, req) {
		return
	}
	e.enroll(w, r, tenant, client, user.ID)
}

// selfProved checks that a user who is signed in has proved an enrolment code, if
// the first factor needs one. It answers and returns false if not.
func (e *Endpoint) selfProved(w http.ResponseWriter, r *http.Request, tenant string, client directory.Client, user pgtype.UUID, req selfRequest) bool {
	needs, err := e.needsProof(r, tenant, user)
	if err != nil {
		e.serverError(w, "cannot read the second factor", tenant, err)
		return false
	}
	return !needs || e.proved(w, r, tenant, "user.mfa_enroll", client, user, sessionBinding(req.SessionID), req.EnrolmentCode)
}

// SelfConfirm confirms the new factor of a user who is signed in.
func (e *Endpoint) SelfConfirm(w http.ResponseWriter, r *http.Request, tenant, _ string) {
	client, req, ok := begin[selfRequest](e, w, r, tenant)
	if !ok || !e.codeGiven(w, req.Code) {
		return
	}
	user, ok := e.signedIn(w, r, tenant, "user.mfa_enroll", client, req)
	if !ok || !e.selfProved(w, r, tenant, client, user.ID, req) || !e.confirm(w, r, tenant, client, user.ID, req.Code, "session") {
		return
	}
	e.usedUp(r, tenant, user.ID)
	if !req.RecoveryCodes {
		w.WriteHeader(http.StatusNoContent) // as before: a client that asks for no codes gets none
		return
	}
	// The codes of the first factor are shown once, here.
	reply(w, http.StatusOK, recoveryCodesBody{RecoveryCodes: e.firstRecoveryCodes(r, tenant, user.ID)})
}

// SelfRecoveryCodes makes new recovery codes for a user who is signed in, which
// void the old ones. Like the removal of the factor it needs the password and a
// code of the factor (a recovery code works), because whoever has the password
// alone must not be able to void the codes of the user, or learn new ones.
func (e *Endpoint) SelfRecoveryCodes(w http.ResponseWriter, r *http.Request, tenant, _ string) {
	client, req, ok := begin[selfRequest](e, w, r, tenant)
	if !ok || !e.codeGiven(w, req.Code) {
		return
	}
	user, ok := e.signedIn(w, r, tenant, "user.mfa_recovery_regenerate", client, req)
	if !ok {
		return
	}
	if err := e.factors.Verify(r.Context(), tenant, user.ID, req.Code); err != nil {
		e.codeRefused(w, r, tenant, "user.mfa_recovery_regenerate", client, user.ID, err)
		return
	}
	codes, err := e.factors.NewRecoveryCodes(r.Context(), tenant, user.ID)
	if errors.Is(err, totp.ErrNoFactor) || errors.Is(err, totp.ErrNoUser) { // removed meanwhile
		fail(w, http.StatusConflict, "mfa_not_enrolled", "the user has no second factor")
		return
	}
	if err != nil {
		e.serverError(w, "cannot make recovery codes", tenant, err)
		return
	}
	e.record(r, tenant, "user.mfa_recovery_regenerate", audit.Success, audit.Actor{Type: audit.User, ID: user.Subject(), Realm: tenant},
		audit.Target{Type: "user", ID: user.Subject()}, map[string]any{"client": client.ID})
	reply(w, http.StatusOK, recoveryCodesBody{RecoveryCodes: codes})
}

// SelfRemove removes the factor of a user who is signed in and proves it with a
// code. A tenant that requires the factor does not allow it.
func (e *Endpoint) SelfRemove(w http.ResponseWriter, r *http.Request, tenant, _ string) {
	client, req, ok := begin[selfRequest](e, w, r, tenant)
	if !ok || !e.codeGiven(w, req.Code) {
		return
	}
	user, ok := e.signedIn(w, r, tenant, "user.mfa_remove", client, req)
	if !ok {
		return
	}
	if policy, ok := e.policy(w, r, tenant); !ok {
		return
	} else if policy == directory.MFARequired {
		fail(w, http.StatusConflict, "mfa_mandatory", "the tenant requires a second factor; an administrator resets it")
		return
	}
	if err := e.factors.Verify(r.Context(), tenant, user.ID, req.Code); err != nil {
		e.codeRefused(w, r, tenant, "user.mfa_remove", client, user.ID, err)
		return
	}
	err := e.factors.Remove(r.Context(), tenant, user.ID)
	if err != nil && !errors.Is(err, totp.ErrNoFactor) { // removed meanwhile
		e.serverError(w, "cannot remove the second factor", tenant, err)
		return
	}
	e.record(r, tenant, "user.mfa_remove", audit.Success, audit.Actor{Type: audit.User, ID: user.Subject(), Realm: tenant},
		audit.Target{Type: "user", ID: user.Subject()}, map[string]any{"client": client.ID})
	w.WriteHeader(http.StatusNoContent)
}

// secondFactor applies the second factor rules to a request of the direct API
// that acts with the password alone. It answers and returns false unless the
// password is enough, or code is a right code of the factor. A call that cannot
// check a passkey, and a user who has to set up a factor first, are refused
// with the error that names the step of the sign-in.
func (e *Endpoint) secondFactor(w http.ResponseWriter, r *http.Request, tenant, action string, client directory.Client, user directory.User, code string) bool {
	step, err := NextStep(r.Context(), e.pool, e.factors, e.passkeys, tenant, user.ID)
	if err != nil {
		e.serverError(w, "cannot read the second factor", tenant, err)
		return false
	}
	if !step.Needed() {
		return true
	}
	refuse := func(reason, description string) bool {
		e.record(r, tenant, action, audit.Failure, audit.Actor{Type: audit.User, ID: user.Subject(), Realm: tenant},
			audit.Target{Type: "user", ID: user.Subject()}, map[string]any{"client": client.ID, "reason": reason})
		fail(w, http.StatusUnauthorized, reason, description)
		return false
	}
	switch {
	case step.Enrol:
		return refuse(statusMFAEnrollmentRequired, "the tenant requires a second factor: the user sets one up at a sign-in first")
	case !step.Code:
		return refuse(statusMFARequired, "the user has a passkey as the second factor, which this call cannot check: use a password reset")
	case code == "":
		return refuse(statusMFARequired, "the user has a second factor: send its code as code")
	}
	if err := e.factors.Verify(r.Context(), tenant, user.ID, code); err != nil {
		e.codeRefused(w, r, tenant, action, client, user.ID, err)
		return false
	}
	return true
}

// Label is what the authenticator app shows as the name of the service.
func Label(ctx context.Context, pool *pgxpool.Pool, tenant string) string {
	if tenant == directory.SystemTenant {
		return "Tugra"
	}
	if b, err := directory.GetBranding(ctx, pool, tenant); err == nil && b.PageTitle != "" {
		return b.PageTitle
	}
	return tenant
}

// Account is what the app shows as the name of the user.
func Account(u directory.User) string {
	for _, name := range []string{u.Email, u.Username, u.Name} {
		if name != "" {
			return name
		}
	}
	return u.Subject()
}
