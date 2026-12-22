package panelauth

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

// binding names the sign-in that answered mfa_enrollment_required, for the proof
// of a code. The challenge is a secret of its holder.
func binding(challenge string) string { return "panel:" + challenge }

// event records something about the enrolment code of a user, who is known by
// now: the password was right.
func (e *Endpoint) event(r *http.Request, realm, action, outcome string, user pgtype.UUID, details map[string]any) {
	subject := directory.UUIDString(user)
	details["via"] = "panel"
	e.o.Audit.Record(r.Context(), audit.Event{
		Tenant: realm, Action: action, Outcome: outcome,
		Actor: audit.Actor{Type: audit.User, ID: subject, Realm: realm}, Target: audit.Target{Type: "user", ID: subject},
		Details: details,
	})
}

// proved answers and returns false unless the sign-in of the request proved an
// enrolment code, now or before. Without it nothing sets up the first factor.
func (e *Endpoint) proved(w http.ResponseWriter, r *http.Request, realm string, user pgtype.UUID, req challengeRequest) bool {
	if e.o.Enrol == nil {
		e.event(r, realm, "user.mfa_enroll", audit.Failure, user, map[string]any{"reason": "enrolment_code_required"})
		fail(w, http.StatusUnauthorized, "enrolment_code_required")
		return false
	}
	ok, err := e.o.Enrol.Store.Proved(r.Context(), realm, user, binding(req.Challenge))
	if err != nil {
		e.serverError(w, "cannot read the enrolment code", realm, err)
		return false
	}
	if ok {
		return true
	}
	if req.EnrolmentCode == "" {
		e.event(r, realm, "user.mfa_enroll", audit.Failure, user, map[string]any{"reason": "enrolment_code_required"})
		fail(w, http.StatusUnauthorized, "enrolment_code_required")
		return false
	}
	source, err := e.o.Enrol.Prove(r.Context(), realm, user, req.EnrolmentCode, binding(req.Challenge))
	var limited *ratelimit.LimitedError
	switch {
	case err == nil:
		e.event(r, realm, "user.mfa_enrol_proof", audit.Success, user, map[string]any{"source": source})
		return true
	case errors.As(err, &limited):
		w.Header().Set("Retry-After", strconv.Itoa(limited.Seconds()))
		e.event(r, realm, "user.mfa_enrol_proof", audit.Failure, user, map[string]any{"reason": "rate_limited"})
		fail(w, http.StatusTooManyRequests, "too_many_attempts")
	case errors.Is(err, enrolcode.ErrInvalid):
		e.event(r, realm, "user.mfa_enrol_proof", audit.Failure, user, map[string]any{"reason": "invalid_code"})
		fail(w, http.StatusUnauthorized, "invalid_enrolment_code")
	default:
		e.serverError(w, "cannot check an enrolment code", realm, err)
	}
	return false
}

// usedUp deletes the code of a user whose factor is set up now.
func (e *Endpoint) usedUp(r *http.Request, realm string, user pgtype.UUID) {
	if e.o.Enrol == nil {
		return
	}
	if err := e.o.Enrol.Store.Forget(r.Context(), realm, user); err != nil {
		e.o.Logger.Error("cannot delete an enrolment code", "tenant", logsafe.Clean(realm), "error", err.Error())
	}
}

// MFAEnrolCode sends the code to the user of a sign-in that answered
// mfa_enrollment_required. 204 says that it is queued; 409
// enrolment_code_unavailable that this user cannot get it by email, so that an
// administrator has to issue one. The system realm has no email.
func (e *Endpoint) MFAEnrolCode(w http.ResponseWriter, r *http.Request) {
	req, ok := begin[challengeRequest](e, w, r)
	if !ok {
		return
	}
	realm, userID, ok := e.open(w, r, req, kindEnroll)
	if !ok {
		return
	}
	user, err := directory.GetUser(r.Context(), e.o.Pool, realm, userID)
	if err == nil && e.o.Enrol != nil {
		err = e.o.Enrol.Send(r.Context(), realm, user)
	} else if err == nil {
		err = mail.ErrNotConfigured
	}
	var limited *ratelimit.LimitedError
	switch {
	case err == nil:
		e.event(r, realm, "user.mfa_enrol_code_send", audit.Success, userID, map[string]any{})
		w.WriteHeader(http.StatusNoContent)
	case errors.As(err, &limited):
		w.Header().Set("Retry-After", strconv.Itoa(limited.Seconds()))
		e.event(r, realm, "user.mfa_enrol_code_send", audit.Failure, userID, map[string]any{"reason": "rate_limited"})
		fail(w, http.StatusTooManyRequests, "too_many_attempts")
	case errors.Is(err, mail.ErrNotConfigured), errors.Is(err, mail.ErrNoRecipient), errors.Is(err, directory.ErrNotFound):
		e.event(r, realm, "user.mfa_enrol_code_send", audit.Failure, userID, map[string]any{"reason": "unavailable"})
		fail(w, http.StatusConflict, "enrolment_code_unavailable")
	default:
		e.serverError(w, "cannot send an enrolment code", realm, err)
	}
}
