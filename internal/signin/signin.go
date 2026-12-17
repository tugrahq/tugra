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
	"net/url"
	"slices"
	"unicode/utf8"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/tugrahq/tugra/internal/directory"
	"github.com/tugrahq/tugra/internal/token"
)

const (
	// Path is the endpoint below an issuer.
	Path = "/sign-in"

	maxRequest  = 16 << 10
	maxPassword = 1024
)

// Endpoint signs users in for every issuer.
type Endpoint struct {
	pool   *pgxpool.Pool
	issuer *token.Issuer
	logger *slog.Logger
}

// NewEndpoint returns the sign-in endpoint.
func NewEndpoint(pool *pgxpool.Pool, issuer *token.Issuer, logger *slog.Logger) *Endpoint {
	return &Endpoint{pool: pool, issuer: issuer, logger: logger}
}

type request struct {
	Login    string `json:"login"`
	Password string `json:"password"`
}

// response is the answer to a sign-in that succeeded. A client has to check
// Status: other values will name a next step, such as a second factor.
type response struct {
	Status      string `json:"status"`
	AccessToken string `json:"access_token"`
	TokenType   string `json:"token_type"`
	ExpiresIn   int    `json:"expires_in"`
}

// Serve signs a user of tenant in. The client authenticates with HTTP Basic
// authentication and needs the direct_sign_in grant.
func (e *Endpoint) Serve(w http.ResponseWriter, r *http.Request, tenant, issuerURL string) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")

	client, ok := e.authenticateClient(w, r, tenant)
	if !ok {
		return
	}
	req, ok := readRequest(w, r)
	if !ok {
		return
	}
	user, err := directory.AuthenticateUser(r.Context(), e.pool, tenant, req.Login, req.Password)
	if errors.Is(err, directory.ErrBadLogin) {
		fail(w, http.StatusUnauthorized, "invalid_credentials", "")
		return
	}
	if err != nil {
		e.serverError(w, "cannot check the credentials", tenant, err)
		return
	}
	sid, err := directory.StartSession(r.Context(), e.pool, tenant, user.ID, client.ID)
	if errors.Is(err, directory.ErrNotFound) { // suspended in the meantime
		fail(w, http.StatusUnauthorized, "invalid_credentials", "")
		return
	}
	if err != nil {
		e.serverError(w, "cannot start the session", tenant, err)
		return
	}
	access, err := directory.UserAccess(r.Context(), e.pool, tenant, user.ID)
	if err != nil {
		e.serverError(w, "cannot read the roles of the user", tenant, err)
		return
	}
	accessToken, err := e.issuer.Access(r.Context(), tenant, issuerURL, token.Access{
		Subject: user.Subject(), Audience: client.TokenAudience(), ClientID: client.ID, SessionID: sid,
		Email: user.Email, Username: user.Username, Name: user.Name,
		Roles: access.Roles, Permissions: access.Permissions,
	})
	if err != nil {
		e.serverError(w, "cannot sign the access token", tenant, err)
		return
	}
	reply(w, http.StatusOK, response{
		Status: "authenticated", AccessToken: accessToken, TokenType: "Bearer", ExpiresIn: int(token.AccessLifetime.Seconds()),
	})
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

// readRequest answers and returns false unless the body is a valid sign-in request.
func readRequest(w http.ResponseWriter, r *http.Request) (request, bool) {
	var req request
	if mediaType, _, err := mime.ParseMediaType(r.Header.Get("Content-Type")); err != nil || mediaType != "application/json" {
		fail(w, http.StatusBadRequest, "invalid_request", "the body has to be application/json")
		return req, false
	}
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxRequest))
	if err := decoder.Decode(&req); err != nil {
		fail(w, http.StatusBadRequest, "invalid_request", "the body is not a valid sign-in request")
		return req, false
	}
	if _, err := decoder.Token(); !errors.Is(err, io.EOF) {
		fail(w, http.StatusBadRequest, "invalid_request", "the body is not a valid sign-in request")
		return req, false
	}
	if req.Login == "" || req.Password == "" || len(req.Password) > maxPassword || !utf8.ValidString(req.Password) {
		fail(w, http.StatusBadRequest, "invalid_request", "login and password are required; a password has at most 1024 bytes")
		return req, false
	}
	return req, true
}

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
