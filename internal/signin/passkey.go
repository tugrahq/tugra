package signin

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/netip"
	"slices"

	"github.com/jackc/pgx/v5/pgtype"

	"github.com/tugrahq/tugra/internal/audit"
	"github.com/tugrahq/tugra/internal/directory"
	"github.com/tugrahq/tugra/internal/logsafe"
	"github.com/tugrahq/tugra/internal/passkey"
	"github.com/tugrahq/tugra/internal/ratelimit"
	"github.com/tugrahq/tugra/internal/session"
	"github.com/tugrahq/tugra/internal/token"
)

// Paths of the sign-in with a passkey below an issuer.
const (
	// PasskeyOptionsPath starts a sign-in with a passkey: it answers with the
	// options for navigator.credentials.get() and a ceremony.
	PasskeyOptionsPath = "/sign-in/passkey/options"
	// PasskeyPath ends it with the answer of the authenticator.
	PasskeyPath = "/sign-in/passkey"
)

// passkeyAnswer is the answer of an authenticator to a ceremony.
type passkeyAnswer struct {
	// Ceremony is the value that the options call gave.
	Ceremony string `json:"ceremony"`
	// Credential is the PublicKeyCredential that navigator.credentials.get()
	// returned, as JSON (with its binary fields in base64url).
	Credential json.RawMessage `json:"credential"`
}

type passkeyOptionsRequest struct {
	IP string `json:"ip"`
	// Challenge is set by the second factor: the challenge that answered
	// mfa_required.
	Challenge string `json:"challenge"`
}

type passkeyOptionsResponse struct {
	Ceremony  string          `json:"ceremony"`
	Options   json.RawMessage `json:"options"`
	ExpiresIn int             `json:"expires_in"`
}

type passkeySignInRequest struct {
	Passkey  *passkeyAnswer `json:"passkey"`
	Audience string         `json:"audience"`
	IP       string         `json:"ip"`
	// UserAgent is the User-Agent header of the end user, optional.
	UserAgent string `json:"user_agent"`
}

func (r passkeySignInRequest) clientHint() (string, string) { return r.IP, r.UserAgent }

// WithPasskeys turns the sign-in with a passkey, and the passkey as a second
// factor, on. Without it the calls answer 404 and a challenge never offers one.
func (e *Endpoint) WithPasskeys(s *passkey.Store) *Endpoint {
	e.passkeys = s
	return e
}

// PasskeyOptions starts a sign-in with a passkey for a user who is not known
// yet: the authenticator offers the passkeys that it has for this site.
func (e *Endpoint) PasskeyOptions(w http.ResponseWriter, r *http.Request, tenant, _ string) {
	client, req, ok := begin[passkeyOptionsRequest](e, w, r, tenant)
	if !ok || !e.passkeysOn(w) {
		return
	}
	address, ok := socialAddress(w, req.IP)
	if !ok || !e.socialLimit(w, r, ratelimit.PasskeyStart, tenant, client, address) {
		return
	}
	options, ceremony, err := e.passkeys.BeginLogin(r.Context(), tenant)
	if err != nil {
		e.serverError(w, "cannot start a passkey sign-in", tenant, err)
		return
	}
	reply(w, http.StatusOK, passkeyOptionsResponse{Ceremony: ceremony, Options: options, ExpiresIn: int(passkey.CeremonyTTL.Seconds())})
}

// PasskeySignIn signs a user in with a passkey. A passkey that checked the user
// is the whole sign-in: the possession of the key and the check are two
// factors. One that did not is the first step, and the second factor of the
// user (or of the policy) follows it.
func (e *Endpoint) PasskeySignIn(w http.ResponseWriter, r *http.Request, tenant, issuerURL string) {
	client, req, ok := begin[passkeySignInRequest](e, w, r, tenant)
	if !ok || !e.passkeysOn(w) {
		return
	}
	if req.Passkey == nil || req.Passkey.Ceremony == "" || len(req.Passkey.Credential) == 0 {
		fail(w, http.StatusBadRequest, "invalid_request", "passkey with ceremony and credential is required")
		return
	}
	audience, err := client.AudienceFor(req.Audience)
	if err != nil {
		fail(w, http.StatusBadRequest, "invalid_request", "the client may not request this audience")
		return
	}
	address, ok := socialAddress(w, req.IP)
	if !ok || !e.socialLimit(w, r, ratelimit.PasskeyFinish, tenant, client, address) {
		return
	}
	got, err := e.passkeys.FinishLogin(r.Context(), tenant, req.Passkey.Ceremony, req.Passkey.Credential)
	if !e.passkeyResult(w, r, tenant, client, got, err) {
		return
	}
	user, err := directory.GetUser(r.Context(), e.pool, tenant, got.User)
	if err != nil || user.State != "active" {
		e.recordFailure(r, tenant, "passkey.sign_in", client, "invalid_assertion")
		fail(w, http.StatusUnauthorized, "invalid_credentials", "")
		return
	}
	amr := session.PasskeyAMR("", got.BackedUp, got.UserVerified)
	if !got.UserVerified && e.challengedAfter(w, r, tenant, client, user, req.Audience, "", amr) {
		return
	}
	tokens, err := e.sessions.StartWith(r.Context(), tenant, issuerURL, user, client, audience, amr)
	if errors.Is(err, directory.ErrNotFound) {
		fail(w, http.StatusUnauthorized, "invalid_credentials", "")
		return
	}
	if err != nil {
		e.serverError(w, "cannot start the session", tenant, err)
		return
	}
	e.recordPasskeySignIn(r, tenant, client, user.Subject(), got, audience, amr)
	reply(w, http.StatusOK, signInResponse{
		Status: "authenticated", AccessToken: tokens.Access, RefreshToken: tokens.Refresh,
		TokenType: "Bearer", ExpiresIn: int(token.AccessLifetime.Seconds()),
	})
}

// passkeysOn answers 404 and returns false if passkeys are not turned on.
func (e *Endpoint) passkeysOn(w http.ResponseWriter) bool {
	if e.passkeys == nil {
		fail(w, http.StatusNotFound, "not_found", "passkeys are not turned on")
		return false
	}
	return true
}

// passkeyResult answers and returns false unless err says that the passkey was
// right. A passkey whose counter went back is refused and logged.
func (e *Endpoint) passkeyResult(w http.ResponseWriter, r *http.Request, tenant string, client directory.Client, got passkey.Assertion, err error) bool {
	switch {
	case err == nil:
		return true
	case errors.Is(err, passkey.ErrCloned):
		e.logger.Warn("passkey counter went back; the passkey may be cloned", "tenant", logsafe.Clean(tenant), "user", directory.UUIDString(got.User))
		e.record(r, tenant, "passkey.sign_in", audit.Failure, audit.Actor{Type: audit.User, ID: directory.UUIDString(got.User), Realm: tenant},
			audit.Target{Type: "passkey", ID: directory.UUIDString(got.Passkey)}, map[string]any{"client": client.ID, "reason": "cloned"})
		fail(w, http.StatusUnauthorized, "invalid_credentials", "")
	case errors.Is(err, passkey.ErrAssertion):
		e.recordFailure(r, tenant, "passkey.sign_in", client, "invalid_assertion")
		fail(w, http.StatusUnauthorized, "invalid_credentials", "")
	default:
		e.serverError(w, "cannot check a passkey", tenant, err)
	}
	return false
}

func (e *Endpoint) recordPasskeySignIn(r *http.Request, tenant string, client directory.Client, subject string, got passkey.Assertion, audience string, amr []string) {
	e.record(r, tenant, "passkey.sign_in", audit.Success, audit.Actor{Type: audit.User, ID: subject, Realm: tenant},
		audit.Target{Type: "passkey", ID: directory.UUIDString(got.Passkey)},
		map[string]any{"client": client.ID, "audience": audience, "amr": amr, "user_verified": got.UserVerified})
}

// MFAPasskeyOptions starts the answer of a passkey to a challenge of the user.
func (e *Endpoint) MFAPasskeyOptions(w http.ResponseWriter, r *http.Request, tenant, _ string) {
	client, req, ok := begin[challengeRequest](e, w, r, tenant)
	if !ok || !e.passkeysOn(w) {
		return
	}
	data, user, ok := e.open(w, r, tenant, client, req.Challenge, kindVerify)
	if !ok {
		return
	}
	if data.Prior != nil {
		fail(w, http.StatusConflict, "passkey_not_allowed", "a passkey cannot follow a passkey")
		return
	}
	if !e.socialLimit(w, r, ratelimit.PasskeyStart, tenant, client, netip.Addr{}) {
		return
	}
	options, ceremony, err := e.passkeys.BeginAssertion(r.Context(), tenant, user)
	switch {
	case errors.Is(err, passkey.ErrNoUser):
		fail(w, http.StatusConflict, "mfa_not_enrolled", "the user has no passkey")
	case err != nil:
		e.serverError(w, "cannot start a passkey assertion", tenant, err)
	default:
		reply(w, http.StatusOK, passkeyOptionsResponse{Ceremony: ceremony, Options: options, ExpiresIn: int(passkey.CeremonyTTL.Seconds())})
	}
}

// mfaWithPasskey finishes a challenge with a passkey in place of a code.
func (e *Endpoint) mfaWithPasskey(w http.ResponseWriter, r *http.Request, tenant, issuerURL string, client directory.Client, user pgtype.UUID, req challengeRequest, data challenge) {
	if !e.passkeysOn(w) {
		return
	}
	if data.Prior != nil || req.Passkey.Ceremony == "" || len(req.Passkey.Credential) == 0 {
		fail(w, http.StatusBadRequest, "invalid_request", "a passkey with ceremony and credential, and not after a passkey")
		return
	}
	if !e.socialLimit(w, r, ratelimit.PasskeyFinish, tenant, client, netip.Addr{}) {
		return
	}
	got, err := e.passkeys.FinishAssertion(r.Context(), tenant, user, req.Passkey.Ceremony, req.Passkey.Credential)
	if !e.passkeyResult(w, r, tenant, client, got, err) {
		return
	}
	amr := []string{"pwd"}
	if data.IDP != "" {
		amr = []string{"fed"}
	}
	amr = slices.Concat(amr, session.PasskeyAMR("", got.BackedUp, got.UserVerified))
	if !slices.Contains(amr, "mfa") {
		amr = append(amr, "mfa")
	}
	e.finishWith(w, r, tenant, issuerURL, client, user, req.Challenge, data, nil, amr)
}
