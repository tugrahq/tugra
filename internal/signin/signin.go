// Package signin is the direct sign-in API: a trusted backend sends the
// credentials of a user and receives tokens.
package signin

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"mime"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strconv"

	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/tugrahq/tugra/internal/audit"
	"github.com/tugrahq/tugra/internal/clientip"
	"github.com/tugrahq/tugra/internal/directory"
	"github.com/tugrahq/tugra/internal/enrolcode"
	"github.com/tugrahq/tugra/internal/logsafe"
	"github.com/tugrahq/tugra/internal/mail"
	"github.com/tugrahq/tugra/internal/onetime"
	"github.com/tugrahq/tugra/internal/passkey"
	"github.com/tugrahq/tugra/internal/ratelimit"
	"github.com/tugrahq/tugra/internal/session"
	"github.com/tugrahq/tugra/internal/suspicious"
	"github.com/tugrahq/tugra/internal/token"
	"github.com/tugrahq/tugra/internal/totp"
)

// Paths of the endpoints below an issuer.
const (
	Path               = "/sign-in"
	SignOutPath        = "/sign-out"
	ChangePasswordPath = "/change-password"
	PasswordResetPath  = "/password-reset"
	// AcceptInvitationPath sets the password of an invited user.
	AcceptInvitationPath = "/invitations/accept"
)

const (
	maxRequest  = 16 << 10
	maxPassword = 1024
)

// Endpoint serves the direct API for every issuer.
type Endpoint struct {
	pool          *pgxpool.Pool
	sessions      *session.Service
	authenticator *Authenticator
	factors       *totp.Store
	challenges    *onetime.Store
	enrol         *enrolcode.Service
	audit         *audit.Recorder
	logger        *slog.Logger
	limiter       *ratelimit.Limiter
	social        *SocialOptions
	passkeys      *passkey.Store
	// ClientIP says where a request comes from, for the limit of the client
	// authentication. Without it only the client is counted. Set it before the
	// endpoint is used.
	ClientIP *clientip.Resolver
}

// NewEndpoint returns the direct API. factors checks the second factor.
func NewEndpoint(pool *pgxpool.Pool, sessions *session.Service, limiter *ratelimit.Limiter, factors *totp.Store, recorder *audit.Recorder, logger *slog.Logger) *Endpoint {
	return &Endpoint{
		pool: pool, sessions: sessions, authenticator: NewAuthenticator(pool, limiter, logger),
		factors: factors, challenges: onetime.New(pool), audit: recorder, logger: logger, limiter: limiter,
	}
}

type signInRequest struct {
	Login    string `json:"login"`
	Password string `json:"password"`
	IP       string `json:"ip"`
	// UserAgent is the User-Agent header of the end user. It is optional and is
	// used to notice a sign-in from a browser that the user has not used before.
	UserAgent string `json:"user_agent"`
	// Audience is the audience of the access token. Without it, the client's own.
	Audience string `json:"audience"`
}

func (r signInRequest) clientHint() (string, string) { return r.IP, r.UserAgent }

type signOutRequest struct {
	SessionID string `json:"session_id"`
}

type changePasswordRequest struct {
	Login       string `json:"login"`
	Password    string `json:"password"`
	NewPassword string `json:"new_password"`
	// Code is a code of the second factor, needed if the user has one.
	Code string `json:"code"`
	IP   string `json:"ip"`
}

// signInResponse is the answer to a sign-in that succeeded. A client has to
// check Status: other answers name a next step, see challengeResponse.
type signInResponse struct {
	Status       string `json:"status"`
	AccessToken  string `json:"access_token"`
	RefreshToken string `json:"refresh_token,omitempty"`
	TokenType    string `json:"token_type"`
	ExpiresIn    int    `json:"expires_in"`
	// RecoveryCodes are the recovery codes of a user who set up the first
	// factor with this sign-in. They are shown once.
	RecoveryCodes []string `json:"recovery_codes,omitempty"`
}

// Serve signs a user of tenant in. The client authenticates with HTTP Basic
// authentication and needs the direct_sign_in grant.
func (e *Endpoint) Serve(w http.ResponseWriter, r *http.Request, tenant, issuerURL string) {
	client, req, ok := begin[signInRequest](e, w, r, tenant)
	if !ok {
		return
	}
	if req.Login == "" || !validPassword(req.Password) {
		fail(w, http.StatusBadRequest, "invalid_request", "login and password are required; a password has at most 1024 bytes")
		return
	}
	// Before the password is checked, so that a refused audience tells nothing
	// about the account.
	audience, err := client.AudienceFor(req.Audience)
	if err != nil {
		fail(w, http.StatusBadRequest, "invalid_request", "the client may not request this audience")
		return
	}
	user, ok := e.authenticateUser(w, r, client, "user.sign_in", tenant, req.Login, req.Password, req.IP)
	if !ok || e.challenged(w, r, tenant, client, user, req.Audience, "") {
		return
	}
	tokens, err := e.sessions.Start(r.Context(), tenant, issuerURL, user, client, audience)
	if errors.Is(err, directory.ErrNotFound) { // suspended in the meantime
		fail(w, http.StatusUnauthorized, "invalid_credentials", "")
		return
	}
	if err != nil {
		e.serverError(w, "cannot start the session", tenant, err)
		return
	}
	e.record(r, tenant, "user.sign_in", audit.Success, audit.Actor{Type: audit.User, ID: user.Subject(), Realm: tenant},
		audit.Target{Type: "user", ID: user.Subject()}, map[string]any{"client": client.ID, "audience": audience, "amr": session.Password})
	reply(w, http.StatusOK, signInResponse{
		Status: "authenticated", AccessToken: tokens.Access, RefreshToken: tokens.Refresh,
		TokenType: "Bearer", ExpiresIn: int(token.AccessLifetime.Seconds()),
	})
}

// SignOut ends a session of the client.
func (e *Endpoint) SignOut(w http.ResponseWriter, r *http.Request, tenant, _ string) {
	client, req, ok := begin[signOutRequest](e, w, r, tenant)
	if !ok {
		return
	}
	err := e.sessions.End(r.Context(), tenant, client, req.SessionID)
	if errors.Is(err, directory.ErrInvalid) {
		fail(w, http.StatusBadRequest, "invalid_request", "session_id is not a session id")
		return
	}
	if err != nil {
		e.serverError(w, "cannot end the session", tenant, err)
		return
	}
	e.record(r, tenant, "session.end", audit.Success, audit.Actor{Type: audit.Client, ID: client.ID, Realm: tenant},
		audit.Target{Type: "session", ID: req.SessionID}, nil)
	w.WriteHeader(http.StatusNoContent)
}

// ChangePassword replaces the password of a user who knows the current one and
// ends all of the user's sessions. A user who has a second factor sends a code
// as well.
func (e *Endpoint) ChangePassword(w http.ResponseWriter, r *http.Request, tenant, _ string) {
	client, req, ok := begin[changePasswordRequest](e, w, r, tenant)
	if !ok {
		return
	}
	if req.Login == "" || !validPassword(req.Password) || req.NewPassword == "" {
		fail(w, http.StatusBadRequest, "invalid_request", "login, password and new_password are required")
		return
	}
	user, ok := e.authenticateLocalUser(w, r, client, "user.password_change", tenant, req.Login, req.Password, req.IP)
	if !ok {
		return
	}
	if !e.secondFactor(w, r, tenant, "user.password_change", client, user, req.Code) {
		return
	}
	err := directory.ChangeOwnPassword(r.Context(), e.pool, tenant, user, req.NewPassword, pgtype.UUID{})
	if errors.Is(err, directory.ErrBadLogin) { // the password changed meanwhile
		e.recordFailure(r, tenant, "user.password_change", client, "invalid_credentials")
		fail(w, http.StatusUnauthorized, "invalid_credentials", "")
		return
	}
	if errors.Is(err, directory.ErrInvalid) {
		fail(w, http.StatusBadRequest, "invalid_request", err.Error())
		return
	}
	if err != nil {
		e.serverError(w, "cannot change the password", tenant, err)
		return
	}
	e.record(r, tenant, "user.password_change", audit.Success, audit.Actor{Type: audit.User, ID: user.Subject(), Realm: tenant},
		audit.Target{Type: "user", ID: user.Subject()}, map[string]any{"client": client.ID})
	w.WriteHeader(http.StatusNoContent)
}

type passwordResetRequest struct {
	Email string `json:"email"`
	IP    string `json:"ip"`
}

// ResetRequester starts a password reset for whoever has the address in tenant,
// if anybody. ip is the address of the end user and may be invalid.
type ResetRequester func(ctx context.Context, tenant, email string, ip netip.Addr) error

// PasswordReset returns the endpoint that sends a reset link to the address
// that it is given. The answer is the same whether an account exists or not.
func (e *Endpoint) PasswordReset(request ResetRequester) func(w http.ResponseWriter, r *http.Request, tenant, issuerURL string) {
	return func(w http.ResponseWriter, r *http.Request, tenant, _ string) {
		_, req, ok := begin[passwordResetRequest](e, w, r, tenant)
		if !ok {
			return
		}
		var address netip.Addr
		if req.IP != "" {
			var err error
			if address, err = netip.ParseAddr(req.IP); err != nil {
				fail(w, http.StatusBadRequest, "invalid_request", "ip is not an IP address")
				return
			}
		}
		err := request(r.Context(), tenant, req.Email, address)
		var limited *ratelimit.LimitedError
		switch {
		case errors.As(err, &limited):
			w.Header().Set("Retry-After", strconv.Itoa(limited.Seconds()))
			fail(w, http.StatusTooManyRequests, "too_many_attempts", "")
		case errors.Is(err, directory.ErrInvalid):
			fail(w, http.StatusBadRequest, "invalid_request", "email is not an email address")
		case errors.Is(err, mail.ErrNotConfigured):
			fail(w, http.StatusConflict, "smtp_not_configured", "")
		case err != nil:
			e.serverError(w, "cannot request a password reset", tenant, err)
		default:
			w.WriteHeader(http.StatusNoContent)
		}
	}
}

type acceptRequest struct {
	Token    string `json:"token"`
	Password string `json:"password"`
}

// InvitationAccepter uses up the token of an invitation and sets the password.
// It returns onetime.ErrInvalid for a token that does not work and
// directory.ErrInvalid for a password that the policy refuses.
type InvitationAccepter func(ctx context.Context, tenant, token, password string) error

// AcceptInvitation returns the endpoint for an application that asks for the
// password of an invited user itself.
func (e *Endpoint) AcceptInvitation(accept InvitationAccepter) func(w http.ResponseWriter, r *http.Request, tenant, issuerURL string) {
	return func(w http.ResponseWriter, r *http.Request, tenant, _ string) {
		_, req, ok := begin[acceptRequest](e, w, r, tenant)
		if !ok {
			return
		}
		err := accept(r.Context(), tenant, req.Token, req.Password)
		switch {
		case errors.Is(err, onetime.ErrInvalid):
			fail(w, http.StatusBadRequest, "invalid_token", "")
		case errors.Is(err, directory.ErrInvalid):
			fail(w, http.StatusBadRequest, "invalid_request", "the password needs at least 8 characters and at most 1024 bytes")
		case err != nil:
			e.serverError(w, "cannot accept an invitation", tenant, err)
		default:
			w.WriteHeader(http.StatusNoContent)
		}
	}
}

// begin starts every request of the direct API: it authenticates the client and
// reads the body.
func begin[T any](e *Endpoint, w http.ResponseWriter, r *http.Request, tenant string) (directory.Client, T, bool) {
	var req T
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
	client, ok := e.authenticateClient(w, r, tenant)
	if !ok || !readJSON(w, r, &req) {
		return client, req, false
	}
	// The request comes from the backend of the application, so its address is
	// not where the end user is. What a sign-in is compared with is what the
	// backend says about the end user, and nothing if it says nothing.
	var end suspicious.Client
	if h, ok := any(req).(interface{ clientHint() (string, string) }); ok {
		end = suspicious.ParseClient(h.clientHint())
	}
	*r = *r.WithContext(suspicious.WithClient(r.Context(), end))
	return client, req, true
}

// authenticateUser answers and returns false unless the credentials are right.
// The attempt counts against the limits of the account and of ip, the address
// of the end user as the backend saw it; without one only the account counts.
func (e *Endpoint) authenticateUser(w http.ResponseWriter, r *http.Request, client directory.Client, action, tenant, login, secret, ip string) (directory.User, bool) {
	return e.authenticateWith(e.authenticator.Authenticate, w, r, client, action, tenant, login, secret, ip)
}

// authenticateLocalUser is authenticateUser for the local password only.
func (e *Endpoint) authenticateLocalUser(w http.ResponseWriter, r *http.Request, client directory.Client, action, tenant, login, secret, ip string) (directory.User, bool) {
	return e.authenticateWith(e.authenticator.AuthenticateLocal, w, r, client, action, tenant, login, secret, ip)
}

// WithLDAP turns on the sign-in with the LDAP servers of the tenants.
func (e *Endpoint) WithLDAP(o LDAPOptions) *Endpoint {
	e.authenticator.WithLDAP(o)
	return e
}

func (e *Endpoint) authenticateWith(check func(context.Context, string, string, string, netip.Addr) (directory.User, error), w http.ResponseWriter, r *http.Request, client directory.Client, action, tenant, login, secret, ip string) (directory.User, bool) {
	var address netip.Addr
	if ip != "" {
		var err error
		if address, err = netip.ParseAddr(ip); err != nil {
			fail(w, http.StatusBadRequest, "invalid_request", "ip is not an IP address")
			return directory.User{}, false
		}
	}
	user, err := check(r.Context(), tenant, login, secret, address)
	var limited *ratelimit.LimitedError
	switch {
	case errors.As(err, &limited):
		w.Header().Set("Retry-After", strconv.Itoa(limited.Seconds()))
		if !limited.Busy { // no attempt was made, so there is nothing to record
			e.recordFailure(r, tenant, action, client, "rate_limited")
		}
		fail(w, http.StatusTooManyRequests, "too_many_attempts", "")
	case errors.Is(err, ErrBadCredentials):
		e.recordFailure(r, tenant, action, client, "invalid_credentials")
		fail(w, http.StatusUnauthorized, "invalid_credentials", "")
	case err != nil:
		e.serverError(w, "cannot check the credentials", tenant, err)
	default:
		return user, true
	}
	return directory.User{}, false
}

// record stores an audit event of the request.
func (e *Endpoint) record(r *http.Request, tenant, action, outcome string, actor audit.Actor, target audit.Target, details map[string]any) {
	e.audit.Record(r.Context(), audit.Event{Tenant: tenant, Action: action, Outcome: outcome, Actor: actor, Target: target, Details: details})
}

// recordFailure stores a sign-in that did not work. The login that was typed is
// not stored, as it may be a password in the wrong field. The same reason is
// given for an account that exists and one that does not.
func (e *Endpoint) recordFailure(r *http.Request, tenant, action string, client directory.Client, reason string) {
	e.record(r, tenant, action, audit.Failure, audit.Actor{Type: audit.Anonymous, Realm: tenant},
		audit.Target{Type: "client", ID: client.ID}, map[string]any{"reason": reason})
}

// authenticateClient answers and returns false unless the request comes from a
// confidential client that holds the direct_sign_in grant.
func (e *Endpoint) authenticateClient(w http.ResponseWriter, r *http.Request, tenant string) (directory.Client, bool) {
	id, secret, ok := r.BasicAuth()
	if ok {
		// Credentials are form-encoded in the header, as at the token endpoint.
		id, secret = unescape(id), unescape(secret)
	}
	// Like the token endpoint: only wrong secrets count against the client and
	// its address.
	var check *ratelimit.Check
	var limited *ratelimit.LimitedError
	tooMany := func() (directory.Client, bool) {
		w.Header().Set("Retry-After", strconv.Itoa(limited.Seconds()))
		fail(w, http.StatusTooManyRequests, "too_many_attempts", "")
		return directory.Client{}, false
	}
	if ok && e.limiter != nil {
		var source netip.Addr
		if e.ClientIP != nil {
			source = e.ClientIP.Addr(r)
		}
		var err error
		check, err = e.limiter.Check(r.Context(), ratelimit.TokenClient, tenant, ratelimit.Subjects{User: id, Source: source})
		switch {
		case errors.As(err, &limited):
			return tooMany()
		case err != nil:
			e.serverError(w, "cannot count the client authentication", tenant, err)
			return directory.Client{}, false
		}
		defer check.Done()
	}
	client, err := directory.AuthenticateClient(r.Context(), e.pool, tenant, id, secret)
	if check != nil && errors.Is(err, directory.ErrBadCredentials) {
		cerr := check.Failed(r.Context())
		var pgErr *pgconn.PgError
		switch {
		case errors.As(cerr, &limited):
			return tooMany()
		case errors.As(cerr, &pgErr) && pgErr.Code == "23503": // there is no such tenant
		case cerr != nil:
			e.serverError(w, "cannot count the client authentication", tenant, cerr)
			return directory.Client{}, false
		}
	}
	if err == nil && check != nil {
		// The client is right: counters that cannot be cleared do not undo that.
		if cerr := check.Succeeded(r.Context()); cerr != nil {
			e.logger.Error("cannot reset the client attempts", "tenant", logsafe.Clean(tenant), "error", cerr.Error())
		}
	}
	switch {
	case !ok || errors.Is(err, directory.ErrBadCredentials):
		w.Header().Set("WWW-Authenticate", `Basic realm="tugra"`)
		fail(w, http.StatusUnauthorized, "invalid_client", "")
	case err != nil:
		e.serverError(w, "cannot authenticate the client", tenant, err)
	case !slices.Contains(client.Grants, directory.GrantDirectSignIn):
		fail(w, http.StatusForbidden, "unauthorized_client", "the client may not sign users in")
	default:
		return client, true
	}
	return directory.Client{}, false
}

func unescape(s string) string {
	if v, err := url.QueryUnescape(s); err == nil {
		return v
	}
	return s
}

// readJSON answers and returns false unless the body is one JSON document.
func readJSON(w http.ResponseWriter, r *http.Request, into any) bool {
	if mediaType, _, err := mime.ParseMediaType(r.Header.Get("Content-Type")); err != nil || mediaType != "application/json" {
		fail(w, http.StatusBadRequest, "invalid_request", "the body has to be application/json")
		return false
	}
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxRequest))
	if err := decoder.Decode(into); err != nil {
		fail(w, http.StatusBadRequest, "invalid_request", "the body is not valid")
		return false
	}
	if _, err := decoder.Token(); !errors.Is(err, io.EOF) {
		fail(w, http.StatusBadRequest, "invalid_request", "the body is not valid")
		return false
	}
	return true
}

func validPassword(s string) bool { return ValidPassword(s) }

func (e *Endpoint) serverError(w http.ResponseWriter, message, tenant string, err error) {
	e.logger.Error(message, "tenant", logsafe.Clean(tenant), "error", err.Error())
	fail(w, http.StatusInternalServerError, "server_error", "")
}

func fail(w http.ResponseWriter, status int, code, description string) {
	body := map[string]string{"error": code}
	if description != "" {
		body["error_description"] = description
	}
	reply(w, status, body)
}

func reply(w http.ResponseWriter, status int, body any) {
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(body)
}
