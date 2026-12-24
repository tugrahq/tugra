package oauth

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"mime"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/tugrahq/tugra/internal/directory"
	"github.com/tugrahq/tugra/internal/keys"
	"github.com/tugrahq/tugra/internal/logsafe"
	"github.com/tugrahq/tugra/internal/pat"
	"github.com/tugrahq/tugra/internal/ratelimit"
	"github.com/tugrahq/tugra/internal/secheaders"
	"github.com/tugrahq/tugra/internal/session"
)

// UserInfoPath is the UserInfo endpoint below the issuer of a tenant.
const UserInfoPath = "/userinfo"

// maxUserInfoForm bounds the body of a POST that carries the access token.
const maxUserInfoForm = 16 << 10

// UserInfoOptions are what the UserInfo endpoint needs. All of them are required.
type UserInfoOptions struct {
	Pool   *pgxpool.Pool
	Keys   PublicKeys
	Logger *slog.Logger
	// Tokens checks personal access tokens. Without it the endpoint takes
	// none, and such a token is as invalid as any other text.
	Tokens *pat.Service
}

// UserInfoEndpoint answers UserInfo requests of every tenant.
type UserInfoEndpoint struct{ o UserInfoOptions }

// NewUserInfoEndpoint returns the UserInfo endpoint.
func NewUserInfoEndpoint(o UserInfoOptions) *UserInfoEndpoint { return &UserInfoEndpoint{o: o} }

// Preflight answers the preflight request of a browser for the endpoint, as the
// token endpoint does.
func (e *UserInfoEndpoint) Preflight(w http.ResponseWriter, r *http.Request, tenant, _ string) {
	preflight(w, r, e.o.Pool, e.o.Logger, tenant, []string{http.MethodGet, http.MethodPost}, "Authorization, Content-Type")
}

// Serve answers GET and POST requests to the endpoint of tenant, whose issuer is
// issuerURL, with the claims that the scopes of the sign-in give. The access
// token has to be one that a sign-in of a client of the tenant got, with the
// openid scope, and its session has to be open.
func (e *UserInfoEndpoint) Serve(w http.ResponseWriter, r *http.Request, tenant, issuerURL string) {
	h := w.Header()
	h.Set("Cache-Control", "no-store")
	h.Set("Pragma", "no-cache")
	h.Add("Vary", "Origin")
	raw, ok := accessTokenOf(w, r)
	if !ok {
		return
	}
	// A personal access token is opaque: the prefix says so, before any
	// attempt to read a JWT.
	if pat.Looks(raw) {
		e.servePersonalToken(w, r, tenant, raw)
		return
	}
	set, err := e.o.Keys(r.Context(), tenant)
	if errors.Is(err, keys.ErrNotFound) {
		userInfoError(w, http.StatusUnauthorized, "invalid_token")
		return
	}
	if err != nil {
		e.fail(w, tenant, "cannot read the signing keys", err)
		return
	}
	claims, err := verifyAccessToken(set, issuerURL, raw, time.Now())
	if err != nil {
		userInfoError(w, http.StatusUnauthorized, "invalid_token")
		return
	}
	client, err := directory.GetClient(r.Context(), e.o.Pool, tenant, claims.ClientID)
	if errors.Is(err, directory.ErrNotFound) || err == nil && client.Disabled {
		userInfoError(w, http.StatusUnauthorized, "invalid_token")
		return
	}
	if err != nil {
		e.fail(w, tenant, "cannot read the client", err)
		return
	}
	// A browser may read the answer if it comes from a page of the client.
	if origin := r.Header.Get("Origin"); originAllowed(client.RedirectURIs, origin) {
		h.Set("Access-Control-Allow-Origin", origin)
		secheaders.ReadableByOtherOrigins(h)
	}
	// The token is for the audience of the client, never for the management API
	// or for another client's. A token of client_credentials has no session.
	if claims.Audience[0] != client.TokenAudience() || claims.Audience[0] == directory.ManagementAudience {
		userInfoError(w, http.StatusUnauthorized, "invalid_token")
		return
	}
	open, err := directory.GetOpenSession(r.Context(), e.o.Pool, tenant, claims.SessionID)
	if errors.Is(err, directory.ErrNotFound) || err == nil && (open.ClientID != client.ID || directory.UUIDString(open.UserID) != claims.Subject) {
		userInfoError(w, http.StatusUnauthorized, "invalid_token")
		return
	}
	if err != nil {
		e.fail(w, tenant, "cannot read the session", err)
		return
	}
	if !slices.Contains(open.Scopes, directory.ScopeOpenID) {
		h.Set("WWW-Authenticate", `Bearer error="insufficient_scope", scope="openid"`)
		userInfoError(w, http.StatusForbidden, "insufficient_scope")
		return
	}
	user, err := directory.GetUser(r.Context(), e.o.Pool, tenant, open.UserID)
	if errors.Is(err, directory.ErrNotFound) || err == nil && user.State != "active" {
		userInfoError(w, http.StatusUnauthorized, "invalid_token")
		return
	}
	if err != nil {
		e.fail(w, tenant, "cannot read the user", err)
		return
	}
	body, err := e.claims(r.Context(), tenant, user, open.Scopes)
	if err != nil {
		e.fail(w, tenant, "cannot read the claims", err)
		return
	}
	h.Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(body); err != nil {
		e.o.Logger.Debug("cannot write response", "error", err.Error())
	}
}

// servePersonalToken answers a request with a personal access token. The token
// has to belong to a user of the tenant and name the openid scope, and the
// claims are those of its OpenID Connect scopes, as for a sign-in.
func (e *UserInfoEndpoint) servePersonalToken(w http.ResponseWriter, r *http.Request, tenant, raw string) {
	if e.o.Tokens == nil {
		userInfoError(w, http.StatusUnauthorized, "invalid_token")
		return
	}
	token, err := e.o.Tokens.Authenticate(r.Context(), tenant, r, raw)
	var limited *ratelimit.LimitedError
	switch {
	case errors.As(err, &limited):
		w.Header().Set("Retry-After", strconv.Itoa(limited.Seconds()))
		userInfoError(w, http.StatusTooManyRequests, "rate_limited")
		return
	case errors.Is(err, pat.ErrInvalid):
		userInfoError(w, http.StatusUnauthorized, "invalid_token")
		return
	case err != nil:
		e.fail(w, tenant, "cannot check the personal access token", err)
		return
	}
	if !slices.Contains(token.Scopes, directory.ScopeOpenID) {
		w.Header().Set("WWW-Authenticate", `Bearer error="insufficient_scope", scope="openid"`)
		userInfoError(w, http.StatusForbidden, "insufficient_scope")
		return
	}
	user, err := directory.GetUser(r.Context(), e.o.Pool, tenant, token.UserID)
	if errors.Is(err, directory.ErrNotFound) || err == nil && user.State != "active" {
		userInfoError(w, http.StatusUnauthorized, "invalid_token")
		return
	}
	if err != nil {
		e.fail(w, tenant, "cannot read the user", err)
		return
	}
	scopes := slices.DeleteFunc(slices.Clone(token.Scopes), func(s string) bool { return !slices.Contains(directory.TokenScopes, s) })
	body, err := e.claims(r.Context(), tenant, user, scopes)
	if err != nil {
		e.fail(w, tenant, "cannot read the claims", err)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(body); err != nil {
		e.o.Logger.Debug("cannot write response", "error", err.Error())
	}
}

// claims returns the claims of user for scopes, as the ID token has them.
func (e *UserInfoEndpoint) claims(ctx context.Context, tenant string, user directory.User, scopes []string) (map[string]any, error) {
	settings, err := directory.GetSessionSettings(ctx, e.o.Pool, tenant)
	if err != nil {
		return nil, err
	}
	var access directory.Access
	if slices.Contains(scopes, directory.ScopeProfile) {
		if access, err = directory.UserAccess(ctx, e.o.Pool, tenant, user.ID); err != nil {
			return nil, err
		}
	}
	profile, err := session.WithPhone(ctx, e.o.Pool, tenant, user.ID, scopes, session.Profile(user, access, settings))
	if err != nil {
		return nil, err
	}
	return profile.Claims(scopes), nil
}

func (e *UserInfoEndpoint) fail(w http.ResponseWriter, tenant, message string, err error) {
	e.o.Logger.Error(message, "tenant", logsafe.Clean(tenant), "error", err.Error())
	userInfoError(w, http.StatusInternalServerError, "server_error")
}

// userInfoError answers as RFC 6750 section 3 asks. A token that is missing or
// wrong gets the Bearer challenge.
func userInfoError(w http.ResponseWriter, status int, code string) {
	h := w.Header()
	if status == http.StatusUnauthorized {
		h.Set("WWW-Authenticate", `Bearer realm="tugra", error="invalid_token"`)
	}
	h.Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = w.Write([]byte(`{"error":"` + code + `"}`))
}

// accessTokenOf returns the bearer token of the request: in the Authorization
// header, or for a POST in the form field access_token (RFC 6750 sections 2.1
// and 2.2), never in the URL, where it would end up in logs. If the request has
// none, or two, it has answered it.
func accessTokenOf(w http.ResponseWriter, r *http.Request) (string, bool) {
	fromHeader, hasHeader := bearerOf(r.Header.Get("Authorization"))
	var fromForm string
	if r.Method == http.MethodPost && formRequest(r) {
		r.Body = http.MaxBytesReader(w, r.Body, maxUserInfoForm)
		if err := r.ParseForm(); err != nil {
			userInfoError(w, http.StatusBadRequest, "invalid_request")
			return "", false
		}
		fromForm = r.PostForm.Get("access_token")
		if len(r.PostForm["access_token"]) > 1 {
			userInfoError(w, http.StatusBadRequest, "invalid_request")
			return "", false
		}
	}
	switch {
	case hasHeader && fromForm != "":
		userInfoError(w, http.StatusBadRequest, "invalid_request")
	case hasHeader && fromHeader != "":
		return fromHeader, true
	case fromForm != "":
		return fromForm, true
	default:
		userInfoError(w, http.StatusUnauthorized, "invalid_token")
	}
	return "", false
}

func formRequest(r *http.Request) bool {
	media, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	return err == nil && media == "application/x-www-form-urlencoded"
}

// bearerOf returns the token of an Authorization header of the Bearer scheme,
// whose name is not case sensitive.
func bearerOf(header string) (string, bool) {
	scheme, token, ok := strings.Cut(header, " ")
	if !ok || !strings.EqualFold(scheme, "Bearer") {
		return "", false
	}
	token = strings.TrimLeft(token, " ")
	return token, token != "" && !strings.ContainsAny(token, " \t")
}

// accessClaims are the claims of an access token that UserInfo needs.
type accessClaims struct {
	jwt.Claims
	ClientID  string `json:"client_id"`
	SessionID string `json:"sid"`
}

var errBadToken = errors.New("the access token is not valid")

// verifyAccessToken checks the signature, type, issuer and lifetime of an
// access token against the keys of its issuer, and that it names one audience,
// a client and a session. Whether the session is open and the audience is the
// client's own is for the caller to check.
func verifyAccessToken(set jose.JSONWebKeySet, issuerURL, raw string, now time.Time) (accessClaims, error) {
	var claims accessClaims
	parsed, err := jwt.ParseSigned(raw, []jose.SignatureAlgorithm{jose.RS256})
	if err != nil || len(parsed.Headers) != 1 || parsed.Headers[0].ExtraHeaders[jose.HeaderType] != "at+jwt" {
		return claims, errBadToken
	}
	found := set.Key(parsed.Headers[0].KeyID)
	if len(found) != 1 || parsed.Claims(found[0].Key, &claims) != nil {
		return claims, errBadToken
	}
	if claims.Validate(jwt.Expected{Issuer: issuerURL, Time: now}) != nil || claims.Expiry == nil ||
		len(claims.Audience) != 1 || claims.ClientID == "" || claims.Subject == "" || claims.SessionID == "" {
		return claims, errBadToken
	}
	var id pgtype.UUID
	if id.Scan(claims.SessionID) != nil {
		return claims, errBadToken
	}
	return claims, nil
}
