package signin

import (
	"errors"
	"net/http"
	"strconv"

	"github.com/jackc/pgx/v5/pgtype"

	"github.com/tugrahq/tugra/internal/audit"
	"github.com/tugrahq/tugra/internal/directory"
	"github.com/tugrahq/tugra/internal/enrolcode"
	"github.com/tugrahq/tugra/internal/logsafe"
	"github.com/tugrahq/tugra/internal/mail"
	"github.com/tugrahq/tugra/internal/ratelimit"
)

// The paths of the enrolment code below an issuer.
const (
	// MFAEnrolCodePath sends the code to the user of a sign-in that answered
	// mfa_enrollment_required.
	MFAEnrolCodePath = "/sign-in/mfa/enrol-code"
	// SelfEnrolCodePath does the same for a user who is signed in.
	SelfEnrolCodePath = "/mfa/enrol-code"
)

// proofEnrolmentCode is what mfa_enrollment_required says is needed before the
// factor is set up.
const proofEnrolmentCode = "enrolment_code"

// WithEnrolment gives the endpoint the enrolment codes. Without them nobody can
// set up the first factor under the required policy, because nothing proves
// the second thing.
func (e *Endpoint) WithEnrolment(s *enrolcode.Service) *Endpoint {
	e.enrol = s
	return e
}

// challengeBinding names a sign-in that answered mfa_enrollment_required, for the
// proof of a code. The challenge is a secret of its holder, so nobody else can
// name it.
func challengeBinding(challenge string) string { return "challenge:" + challenge }

// sessionBinding names a session of a user who is signed in.
func sessionBinding(session string) string { return "session:" + session }

// needsProof says whether the first factor of the user needs a code: the tenant
// requires a factor and the user has none.
func (e *Endpoint) needsProof(r *http.Request, tenant string, user pgtype.UUID) (bool, error) {
	confirmed, err := e.factors.Confirmed(r.Context(), tenant, user)
	if err != nil || confirmed {
		return false, err
	}
	policy, err := directory.GetMFAPolicy(r.Context(), e.pool, tenant)
	return policy == directory.MFARequired, err
}

// proved answers and returns false unless the sign-in with the binding proved an
// enrolment code, now or before. code, which may be empty, is tried if it did
// not. Every refusal is in the audit log with the user, who is known by now.
func (e *Endpoint) proved(w http.ResponseWriter, r *http.Request, tenant, action string, client directory.Client, user pgtype.UUID, binding, code string) bool {
	subject := directory.UUIDString(user)
	failure := func(reason string) {
		e.record(r, tenant, action, audit.Failure, audit.Actor{Type: audit.User, ID: subject, Realm: tenant},
			audit.Target{Type: "user", ID: subject}, map[string]any{"client": client.ID, "reason": reason})
	}
	if e.enrol == nil {
		failure("enrolment_code_required")
		fail(w, http.StatusUnauthorized, "enrolment_code_required", "set up of the first second factor needs an enrolment code")
		return false
	}
	ok, err := e.enrol.Store.Proved(r.Context(), tenant, user, binding)
	if err != nil {
		e.serverError(w, "cannot read the enrolment code", tenant, err)
		return false
	}
	if ok {
		return true
	}
	if code == "" {
		failure("enrolment_code_required")
		fail(w, http.StatusUnauthorized, "enrolment_code_required", "set up of the first second factor needs an enrolment code: send it as enrolment_code")
		return false
	}
	source, err := e.enrol.Prove(r.Context(), tenant, user, code, binding)
	var limited *ratelimit.LimitedError
	switch {
	case err == nil:
		e.record(r, tenant, "user.mfa_enrol_proof", audit.Success, audit.Actor{Type: audit.User, ID: subject, Realm: tenant},
			audit.Target{Type: "user", ID: subject}, map[string]any{"client": client.ID, "via": source})
		return true
	case errors.As(err, &limited):
		w.Header().Set("Retry-After", strconv.Itoa(limited.Seconds()))
		e.record(r, tenant, "user.mfa_enrol_proof", audit.Failure, audit.Actor{Type: audit.User, ID: subject, Realm: tenant},
			audit.Target{Type: "user", ID: subject}, map[string]any{"client": client.ID, "reason": "rate_limited"})
		fail(w, http.StatusTooManyRequests, "too_many_attempts", "")
	case errors.Is(err, enrolcode.ErrInvalid):
		e.record(r, tenant, "user.mfa_enrol_proof", audit.Failure, audit.Actor{Type: audit.User, ID: subject, Realm: tenant},
			audit.Target{Type: "user", ID: subject}, map[string]any{"client": client.ID, "reason": "invalid_code"})
		fail(w, http.StatusUnauthorized, "invalid_enrolment_code", "the code is wrong, expired or used")
	default:
		e.serverError(w, "cannot check an enrolment code", tenant, err)
	}
	return false
}

// usedUp deletes the code of a user whose factor is set up now. The factor
// stands whatever happens here: a code that stays can only be proved again for a
// user who has the factor already.
func (e *Endpoint) usedUp(r *http.Request, tenant string, user pgtype.UUID) {
	if e.enrol == nil {
		return
	}
	if err := e.enrol.Store.Forget(r.Context(), tenant, user); err != nil {
		e.logger.Error("cannot delete an enrolment code", "tenant", logsafe.Clean(tenant), "error", err.Error())
	}
}

// sendCode queues the code for the user and answers. 204 says that it is queued;
// 409 enrolment_code_unavailable that this user cannot get it by email, so that
// an administrator has to issue one.
func (e *Endpoint) sendCode(w http.ResponseWriter, r *http.Request, tenant string, client directory.Client, userID pgtype.UUID) {
	subject := directory.UUIDString(userID)
	failure := func(reason string) {
		e.record(r, tenant, "user.mfa_enrol_code_send", audit.Failure, audit.Actor{Type: audit.User, ID: subject, Realm: tenant},
			audit.Target{Type: "user", ID: subject}, map[string]any{"client": client.ID, "reason": reason})
	}
	user, err := directory.GetUser(r.Context(), e.pool, tenant, userID)
	if err == nil && e.enrol != nil {
		err = e.enrol.Send(r.Context(), tenant, user)
	} else if err == nil {
		err = mail.ErrNotConfigured
	}
	var limited *ratelimit.LimitedError
	switch {
	case err == nil:
		e.record(r, tenant, "user.mfa_enrol_code_send", audit.Success, audit.Actor{Type: audit.User, ID: subject, Realm: tenant},
			audit.Target{Type: "user", ID: subject}, map[string]any{"client": client.ID})
		w.WriteHeader(http.StatusNoContent)
	case errors.As(err, &limited):
		w.Header().Set("Retry-After", strconv.Itoa(limited.Seconds()))
		failure("rate_limited")
		fail(w, http.StatusTooManyRequests, "too_many_attempts", "")
	case errors.Is(err, mail.ErrNotConfigured), errors.Is(err, mail.ErrNoRecipient), errors.Is(err, directory.ErrNotFound):
		failure("unavailable")
		fail(w, http.StatusConflict, "enrolment_code_unavailable", "the code cannot be sent by email to this user: ask an administrator for one")
	default:
		e.serverError(w, "cannot send an enrolment code", tenant, err)
	}
}

// MFAEnrolCode sends a code to the user of a sign-in that answered
// mfa_enrollment_required.
func (e *Endpoint) MFAEnrolCode(w http.ResponseWriter, r *http.Request, tenant, _ string) {
	client, req, ok := begin[challengeRequest](e, w, r, tenant)
	if !ok {
		return
	}
	_, user, ok := e.open(w, r, tenant, client, req.Challenge, kindEnroll)
	if !ok {
		return
	}
	e.sendCode(w, r, tenant, client, user)
}

// SelfEnrolCode sends a code to a user who is signed in and needs one to set up
// the first factor.
func (e *Endpoint) SelfEnrolCode(w http.ResponseWriter, r *http.Request, tenant, _ string) {
	client, req, ok := begin[selfRequest](e, w, r, tenant)
	if !ok {
		return
	}
	user, ok := e.signedIn(w, r, tenant, "user.mfa_enroll", client, req)
	if !ok {
		return
	}
	needs, err := e.needsProof(r, tenant, user.ID)
	if err != nil {
		e.serverError(w, "cannot read the second factor", tenant, err)
		return
	}
	if !needs {
		fail(w, http.StatusConflict, "enrolment_code_not_needed", "this user sets up a second factor without a code")
		return
	}
	e.sendCode(w, r, tenant, client, user.ID)
}
