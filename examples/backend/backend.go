// SPDX-License-Identifier: Apache-2.0

// Package backend is an example of an application backend that uses Tugra for
// its users. It shows the two things a backend does:
//
//   - sign a user in: send the login and password to Tugra, with the
//     credentials of its own client, and get an access token back;
//   - verify access tokens: check the signature with the public keys of the
//     tenant, and the typ header, issuer, audience and expiry, without calling
//     Tugra for each request.
//
// A real application would keep the token in an HttpOnly cookie, or keep its
// own session, instead of handing it to the browser as JSON.
package backend

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
)

const (
	leeway       = 30 * time.Second
	minRefetch   = 10 * time.Second // unknown key ids cannot make the backend hammer Tugra
	maxBody      = 1 << 20
	requestLimit = 10 * time.Second
)

// Config says where Tugra is and who this backend is.
type Config struct {
	// Issuer is the URL of the tenant, such as https://id.example.com/t/acme.
	Issuer string
	// ClientID and ClientSecret are the credentials of a client of the tenant that
	// has the direct_sign_in grant.
	ClientID, ClientSecret string
	// Audience is the audience of the tokens the client gets: its audience
	// setting, or its own id. Tokens for another audience are refused.
	Audience string
	// HTTP is used to call Tugra. The default has a timeout.
	HTTP *http.Client
}

// Backend serves POST /login, POST /login/mfa and GET /invoices.
type Backend struct {
	cfg  Config
	http *http.Client

	mu        sync.Mutex
	keys      jose.JSONWebKeySet
	fetchedAt time.Time
}

// New returns a Backend.
func New(cfg Config) *Backend {
	cfg.Issuer = strings.TrimSuffix(cfg.Issuer, "/")
	client := cfg.HTTP
	if client == nil {
		client = &http.Client{Timeout: requestLimit}
	}
	return &Backend{cfg: cfg, http: client}
}

// Handler returns the routes.
func (b *Backend) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /login", b.login)
	mux.HandleFunc("POST /login/mfa", b.loginMFA)
	mux.Handle("GET /invoices", b.require("invoice:read", func(w http.ResponseWriter, _ *http.Request, c *Claims) {
		writeJSON(w, http.StatusOK, map[string]any{"user": c.Subject, "invoices": []string{"INV-1", "INV-2"}})
	}))
	return mux
}

func (b *Backend) login(w http.ResponseWriter, r *http.Request) {
	var in struct{ Login, Password string }
	if err := json.NewDecoder(io.LimitReader(r.Body, maxBody)).Decode(&in); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_request"})
		return
	}
	b.signIn(w, r, "/sign-in", map[string]string{"login": in.Login, "password": in.Password, "ip": clientIP(r)})
}

// loginMFA is the second step of a sign-in that answered mfa_required: the user
// sends the code of the authenticator app.
func (b *Backend) loginMFA(w http.ResponseWriter, r *http.Request) {
	var in struct{ Challenge, Code string }
	if err := json.NewDecoder(io.LimitReader(r.Body, maxBody)).Decode(&in); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_request"})
		return
	}
	b.signIn(w, r, "/sign-in/mfa", map[string]string{"challenge": in.Challenge, "code": in.Code})
}

// signIn sends a step of the sign-in to Tugra and answers with its result.
func (b *Backend) signIn(w http.ResponseWriter, r *http.Request, path string, fields map[string]string) {
	body, _ := json.Marshal(fields)
	req, err := http.NewRequestWithContext(r.Context(), http.MethodPost, b.cfg.Issuer+path, strings.NewReader(string(body)))
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "server_error"})
		return
	}
	// The credentials of the client are form encoded before they are joined.
	req.SetBasicAuth(url.QueryEscape(b.cfg.ClientID), url.QueryEscape(b.cfg.ClientSecret))
	req.Header.Set("Content-Type", "application/json")
	resp, err := b.http.Do(req)
	if err != nil {
		writeJSON(w, http.StatusBadGateway, map[string]string{"error": "identity_unavailable"})
		return
	}
	defer func() { _ = resp.Body.Close() }()
	var out struct {
		Status      string `json:"status"`
		AccessToken string `json:"access_token"`
		ExpiresIn   int    `json:"expires_in"`
		Challenge   string `json:"challenge"`
		Error       string `json:"error"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, maxBody)).Decode(&out); err != nil {
		writeJSON(w, http.StatusBadGateway, map[string]string{"error": "identity_unavailable"})
		return
	}
	switch {
	case resp.StatusCode == http.StatusOK && out.Status == "authenticated":
		writeJSON(w, http.StatusOK, map[string]any{"access_token": out.AccessToken, "expires_in": out.ExpiresIn})
	case resp.StatusCode == http.StatusOK && out.Status == "mfa_required" && out.Challenge != "":
		// The user has a second factor. Ask for the code and send it to /login/mfa
		// with the challenge. A real application keeps the challenge on the server.
		writeJSON(w, http.StatusOK, map[string]any{"status": "mfa_required", "challenge": out.Challenge})
	case out.Error == "invalid_code" || out.Error == "too_many_attempts":
		// Only after the password was right, so it tells nothing about accounts.
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": out.Error})
	default:
		// Any other status names a step that this example does not have, such as
		// mfa_enrollment_required. What went wrong is not passed on: a sign-in
		// tells nothing about which part was wrong.
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "invalid_credentials"})
	}
}

// clientIP is the address of the user, which Tugra uses for rate limiting. Put
// the address that your proxy hands you here, not a header the user can set.
func clientIP(r *http.Request) string {
	host := r.RemoteAddr
	if i := strings.LastIndex(host, ":"); i > 0 {
		host = strings.Trim(host[:i], "[]")
	}
	return host
}

// Claims are the claims of an access token that this backend uses.
type Claims struct {
	Subject     string   `json:"sub"`
	Permissions []string `json:"permissions"`
	Roles       []string `json:"roles"`
}

// require answers 401 without a valid access token and 403 without the
// permission, and calls next otherwise.
func (b *Backend) require(permission string, next func(http.ResponseWriter, *http.Request, *Claims)) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
		if !ok {
			writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "invalid_token"})
			return
		}
		claims, err := b.Verify(r.Context(), raw)
		if err != nil {
			writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "invalid_token"})
			return
		}
		if !slices.Contains(claims.Permissions, permission) {
			writeJSON(w, http.StatusForbidden, map[string]string{"error": "insufficient_permission"})
			return
		}
		next(w, r, claims)
	})
}

// Verify checks an access token and returns its claims.
func (b *Backend) Verify(ctx context.Context, raw string) (*Claims, error) {
	// Only RS256 is accepted: the algorithm is never taken from the token.
	tok, err := jwt.ParseSigned(raw, []jose.SignatureAlgorithm{jose.RS256})
	if err != nil || len(tok.Headers) != 1 {
		return nil, errors.New("not a signed token")
	}
	header := tok.Headers[0]
	// An ID token is signed with the same keys: the type tells them apart.
	if typ, _ := header.ExtraHeaders[jose.HeaderType].(string); !strings.EqualFold(typ, "at+jwt") {
		return nil, errors.New("not an access token")
	}
	key, err := b.key(ctx, header.KeyID)
	if err != nil {
		return nil, err
	}
	var standard jwt.Claims
	var claims Claims
	if err := tok.Claims(key, &standard, &claims); err != nil {
		return nil, errors.New("bad signature")
	}
	err = standard.ValidateWithLeeway(jwt.Expected{Issuer: b.cfg.Issuer, AnyAudience: []string{b.cfg.Audience}, Time: time.Now()}, leeway)
	if err != nil {
		return nil, fmt.Errorf("claims: %w", err)
	}
	if standard.Expiry == nil || claims.Subject == "" {
		return nil, errors.New("claims: no expiry or subject")
	}
	return &claims, nil
}

// key returns the public key with an id. The keys are fetched once and again
// when the id is unknown, which happens after a rotation, but not more often
// than every few seconds.
func (b *Backend) key(ctx context.Context, id string) (any, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if found := b.keys.Key(id); len(found) == 1 {
		return found[0].Key, nil
	}
	if time.Since(b.fetchedAt) < minRefetch {
		return nil, errors.New("unknown key")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, b.cfg.Issuer+"/.well-known/jwks.json", nil)
	if err != nil {
		return nil, err
	}
	resp, err := b.http.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("keys: status %d", resp.StatusCode)
	}
	var set jose.JSONWebKeySet
	if err := json.NewDecoder(io.LimitReader(resp.Body, maxBody)).Decode(&set); err != nil {
		return nil, err
	}
	b.keys, b.fetchedAt = set, time.Now()
	if found := set.Key(id); len(found) == 1 {
		return found[0].Key, nil
	}
	return nil, errors.New("unknown key")
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}
