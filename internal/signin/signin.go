// Package signin is the direct sign-in API: a trusted backend sends the
// credentials of a user and receives tokens.
package signin

import (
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
	"time"
	"unicode/utf8"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/tugrahq/tugra/internal/directory"
	"github.com/tugrahq/tugra/internal/ratelimit"
	"github.com/tugrahq/tugra/internal/session"
	"github.com/tugrahq/tugra/internal/token"
)

// Paths of the endpoints below an issuer.
const (
	Path               = "/sign-in"
	SignOutPath        = "/sign-out"
	ChangePasswordPath = "/change-password"
)

const (
	maxRequest  = 16 << 10
	maxPassword = 1024
)

// Endpoint serves the direct API for every issuer.
type Endpoint struct {
	pool     *pgxpool.Pool
	sessions *session.Service
	limiter  *ratelimit.Limiter
	logger   *slog.Logger
}

// NewEndpoint returns the direct API.
func NewEndpoint(pool *pgxpool.Pool, sessions *session.Service, limiter *ratelimit.Limiter, logger *slog.Logger) *Endpoint {
	return &Endpoint{pool: pool, sessions: sessions, limiter: limiter, logger: logger}
}

type signInRequest struct {
	Login    string `json:"login"`
	Password string `json:"password"`
	IP       string `json:"ip"`
	// Audience is the audience of the access token. Without it, the client's own.
	Audience string `json:"audience"`
}

type signOutRequest struct {
	SessionID string `json:"session_id"`
}

type changePasswordRequest struct {
	Login       string `json:"login"`
	Password    string `json:"password"`
	NewPassword string `json:"new_password"`
	IP          string `json:"ip"`
}

// signInResponse is the answer to a sign-in that succeeded. A client has to
// check Status: other values will name a next step, such as a second factor.
type signInResponse struct {
	Status       string `json:"status"`
	AccessToken  string `json:"access_token"`
	RefreshToken string `json:"refresh_token,omitempty"`
	TokenType    string `json:"token_type"`
	ExpiresIn    int    `json:"expires_in"`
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
	user, ok := e.authenticateUser(w, r, tenant, req.Login, req.Password, req.IP)
	if !ok {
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
	w.WriteHeader(http.StatusNoContent)
}

// ChangePassword replaces the password of a user who knows the current one and
// ends all of the user's sessions.
func (e *Endpoint) ChangePassword(w http.ResponseWriter, r *http.Request, tenant, _ string) {
	_, req, ok := begin[changePasswordRequest](e, w, r, tenant)
	if !ok {
		return
	}
	if req.Login == "" || !validPassword(req.Password) || req.NewPassword == "" {
		fail(w, http.StatusBadRequest, "invalid_request", "login, password and new_password are required")
		return
	}
	user, ok := e.authenticateUser(w, r, tenant, req.Login, req.Password, req.IP)
	if !ok {
		return
	}
	err := directory.SetPassword(r.Context(), e.pool, tenant, user.ID, req.NewPassword)
	if errors.Is(err, directory.ErrInvalid) {
		fail(w, http.StatusBadRequest, "invalid_request", err.Error())
		return
	}
	if err != nil {
		e.serverError(w, "cannot change the password", tenant, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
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
	return client, req, true
}

// authenticateUser answers and returns false unless the credentials are right.
// The attempt counts against the limits of the account and of ip, the address
// of the end user as the backend saw it; without one only the account counts.
func (e *Endpoint) authenticateUser(w http.ResponseWriter, r *http.Request, tenant, login, secret, ip string) (directory.User, bool) {
	var address netip.Addr
	if ip != "" {
		var err error
		if address, err = netip.ParseAddr(ip); err != nil {
			fail(w, http.StatusBadRequest, "invalid_request", "ip is not an IP address")
			return directory.User{}, false
		}
	}
	attempt, err := e.limiter.Begin(r.Context(), tenant, login, address)
	var limited *ratelimit.LimitedError
	if errors.As(err, &limited) {
		w.Header().Set("Retry-After", strconv.Itoa(int(limited.RetryAfter/time.Second)))
		fail(w, http.StatusTooManyRequests, "too_many_attempts", "")
		return directory.User{}, false
	}
	if err != nil {
		e.serverError(w, "cannot count the attempt", tenant, err)
		return directory.User{}, false
	}
	user, err := directory.AuthenticateUser(r.Context(), e.pool, tenant, login, secret)
	if errors.Is(err, directory.ErrBadLogin) {
		fail(w, http.StatusUnauthorized, "invalid_credentials", "")
		return user, false
	}
	if err != nil {
		e.serverError(w, "cannot check the credentials", tenant, err)
		return user, false
	}
	if err := attempt.Succeeded(r.Context()); err != nil {
		e.logger.Error("cannot reset the attempts", "tenant", tenant, "error", err.Error())
	}
	return user, true
}

// authenticateClient answers and returns false unless the request comes from a
// confidential client that holds the direct_sign_in grant.
func (e *Endpoint) authenticateClient(w http.ResponseWriter, r *http.Request, tenant string) (directory.Client, bool) {
	id, secret, ok := r.BasicAuth()
	if ok {
		// Credentials are form-encoded in the header, as at the token endpoint.
		id, secret = unescape(id), unescape(secret)
	}
	client, err := directory.AuthenticateClient(r.Context(), e.pool, tenant, id, secret)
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

func validPassword(s string) bool { return s != "" && len(s) <= maxPassword && utf8.ValidString(s) }

func (e *Endpoint) serverError(w http.ResponseWriter, message, tenant string, err error) {
	e.logger.Error(message, "tenant", tenant, "error", err.Error())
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
