// Package oauth holds the OAuth 2.0 endpoints. It is the only package that uses
// github.com/zitadel/oidc, which parses requests and writes responses.
package oauth

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"log/slog"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"

	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/zitadel/oidc/v3/pkg/oidc"
	"github.com/zitadel/oidc/v3/pkg/op"

	"github.com/tugrahq/tugra/internal/audit"
	"github.com/tugrahq/tugra/internal/clientip"
	"github.com/tugrahq/tugra/internal/directory"
	"github.com/tugrahq/tugra/internal/logsafe"
	"github.com/tugrahq/tugra/internal/ratelimit"
	"github.com/tugrahq/tugra/internal/secheaders"
	"github.com/tugrahq/tugra/internal/session"
	"github.com/tugrahq/tugra/internal/token"
)

const (
	// TokenPath is the token endpoint below an issuer.
	TokenPath = "/oauth/token"
	// RevokePath is the revocation endpoint below an issuer.
	RevokePath = "/revoke"

	maxRequest = 64 << 10
)

// TokenOptions are what the token endpoint needs. All of them are required.
type TokenOptions struct {
	Pool     *pgxpool.Pool
	Issuer   *token.Issuer
	Sessions *session.Service
	Codes    *Codes
	Limiter  *ratelimit.Limiter
	ClientIP *clientip.Resolver
	Audit    *audit.Recorder
	Logger   *slog.Logger
}

// TokenEndpoint issues tokens for every issuer.
type TokenEndpoint struct {
	handler, revoke http.Handler
	server          *tokenServer
}

// NewTokenEndpoint returns the token endpoint.
func NewTokenEndpoint(o TokenOptions) *TokenEndpoint {
	s := &tokenServer{
		pool: o.Pool, issuer: o.Issuer, sessions: o.Sessions, codes: o.Codes, limiter: o.Limiter, clientIP: o.ClientIP,
		audit: o.Audit, logger: o.Logger,
	}
	endpoints := op.Endpoints{Token: op.NewEndpoint(TokenPath)}
	// The library does no CORS. Tugra answers a cross-origin request itself, and
	// only for the origins of the client's redirect URIs (see requestState).
	revocation := op.Endpoints{Revocation: op.NewEndpoint(RevokePath)}
	return &TokenEndpoint{
		handler: op.RegisterServer(s, endpoints, op.WithServerCORSOptions(nil)),
		revoke:  op.RegisterServer(s, revocation, op.WithServerCORSOptions(nil)),
		server:  s,
	}
}

type realm struct{ tenant, url string }

type realmKey struct{}

type stateKey struct{}

// requestState is what the parts of one token request tell each other, and the
// response writer: the address of the caller, and what has to be added to the
// answer once the client is known.
type requestState struct {
	origin     string
	source     netip.Addr
	client     *directory.Client
	retryAfter int
}

func stateOf(ctx context.Context) *requestState { return ctx.Value(stateKey{}).(*requestState) }

// Serve answers a token request for the issuer of tenant at issuerURL. The
// request path has to end in TokenPath.
func (e *TokenEndpoint) Serve(w http.ResponseWriter, r *http.Request, tenant, issuerURL string) {
	e.serve(w, r, tenant, issuerURL, TokenPath, e.handler)
}

// Revoke answers a revocation request (RFC 7009) for the issuer of tenant at
// issuerURL. The client authenticates as at the token endpoint.
func (e *TokenEndpoint) Revoke(w http.ResponseWriter, r *http.Request, tenant, issuerURL string) {
	e.serve(w, r, tenant, issuerURL, RevokePath, e.revoke)
}

func (e *TokenEndpoint) serve(w http.ResponseWriter, r *http.Request, tenant, issuerURL, path string, handler http.Handler) {
	// RFC 6749 section 5.1.
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
	if r.URL.RawQuery != "" {
		op.WriteError(w, r, oidc.ErrInvalidRequest().WithDescription("parameters belong in the request body"), nil)
		return
	}
	st := &requestState{origin: r.Header.Get("Origin"), source: e.server.clientIP.Addr(r)}
	_, _, basic := r.BasicAuth()
	w = &answer{ResponseWriter: w, st: st, basic: basic}
	ctx := context.WithValue(context.WithValue(r.Context(), realmKey{}, realm{tenant, issuerURL}), stateKey{}, st)
	r = r.Clone(ctx)
	r.URL.Path, r.URL.RawPath = path, ""
	r.Body = http.MaxBytesReader(w, r.Body, maxRequest)
	handler.ServeHTTP(w, r)
}

// Preflight answers the preflight request of a browser that wants to call the
// token endpoint from another origin. It does not say which client the call is
// for, so it allows the origin if a client of the tenant has a redirect URI at
// it. The answer to the call itself is checked against the client.
func (e *TokenEndpoint) Preflight(w http.ResponseWriter, r *http.Request, tenant, _ string) {
	preflight(w, r, e.server.pool, e.server.logger, tenant, []string{http.MethodPost}, "Content-Type")
}

// originOf returns the origin of an absolute URI, as a browser sends it in the
// Origin header, or "" if the URI has none.
func originOf(uri string) string {
	u, err := url.Parse(uri)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return ""
	}
	return strings.ToLower(u.Scheme) + "://" + strings.ToLower(u.Host)
}

// originAllowed reports whether origin is the origin of one of the URIs.
func originAllowed(uris []string, origin string) bool {
	return origin != "" && slices.ContainsFunc(uris, func(u string) bool { return originOf(u) == origin })
}

// answer completes the headers of the answer when they are written: the
// authentication scheme when a client that used the Authorization header is
// refused (RFC 6749 section 5.2), how long to wait when a limit is reached, and
// the CORS headers when the caller is a browser at an origin of the client.
type answer struct {
	http.ResponseWriter
	st    *requestState
	basic bool
	wrote bool
}

func (a *answer) WriteHeader(status int) {
	if !a.wrote {
		a.wrote = true
		h := a.Header()
		if status == http.StatusUnauthorized && a.basic {
			h.Set("WWW-Authenticate", `Basic realm="tugra"`)
		}
		if a.st.retryAfter > 0 {
			h.Set("Retry-After", strconv.Itoa(a.st.retryAfter))
		}
		if a.st.origin != "" {
			h.Add("Vary", "Origin")
			if a.st.client != nil && originAllowed(a.st.client.RedirectURIs, a.st.origin) {
				h.Set("Access-Control-Allow-Origin", a.st.origin)
				secheaders.ReadableByOtherOrigins(h)
			}
		}
	}
	a.ResponseWriter.WriteHeader(status)
}

func (a *answer) Write(b []byte) (int, error) {
	if !a.wrote {
		a.WriteHeader(http.StatusOK)
	}
	return a.ResponseWriter.Write(b)
}

type tokenServer struct {
	op.UnimplementedServer
	pool     *pgxpool.Pool
	issuer   *token.Issuer
	sessions *session.Service
	codes    *Codes
	limiter  *ratelimit.Limiter
	clientIP *clientip.Resolver
	audit    *audit.Recorder
	logger   *slog.Logger
}

// tokenClient is what the library sees of a client. The routes call only the
// methods below; the rest of op.Client is not there.
type tokenClient struct {
	op.Client // nil
	info      directory.Client
}

func (c *tokenClient) GetID() string { return c.info.ID }

// AuthMethod only has to be other than none for a confidential client: the
// secret is already verified.
func (c *tokenClient) AuthMethod() oidc.AuthMethod {
	if c.info.Public {
		return oidc.AuthMethodNone
	}
	return oidc.AuthMethodBasic
}

func (c *tokenClient) GrantTypes() []oidc.GrantType {
	grants := make([]oidc.GrantType, len(c.info.Grants))
	for i, g := range c.info.Grants {
		grants[i] = oidc.GrantType(g)
	}
	return grants
}

// VerifyClient authenticates the client of a token request. A confidential
// client sends its secret, a public client only its id.
func (s *tokenServer) VerifyClient(ctx context.Context, r *op.Request[op.ClientCredentials]) (op.Client, error) {
	// A revocation has no grant, and its clients are the ones of the token endpoint.
	if r.URL.Path != RevokePath {
		switch oidc.GrantType(r.Form.Get("grant_type")) {
		case oidc.GrantTypeClientCredentials, oidc.GrantTypeRefreshToken, oidc.GrantTypeCode:
		default:
			return nil, oidc.ErrUnsupportedGrantType()
		}
	}
	rl, st := ctx.Value(realmKey{}).(realm), stateOf(ctx)
	id, secret := r.Data.ClientID, r.Data.ClientSecret
	if r.Data.ClientAssertion != "" || r.Data.ClientAssertionType != "" {
		return nil, op.NewStatusError(oidc.ErrInvalidClient().WithDescription("client assertions are not supported"), http.StatusUnauthorized)
	}
	if secret == "" {
		return s.publicClient(ctx, rl, st, id, r.Header.Get("Authorization") != "")
	}
	check, err := s.limiter.Check(ctx, ratelimit.TokenClient, rl.tenant, ratelimit.Subjects{User: id, Source: st.source})
	if err != nil {
		return nil, s.refuse(st, rl.tenant, "cannot count the client authentication", err)
	}
	defer check.Done()
	found, err := directory.AuthenticateClient(ctx, s.pool, rl.tenant, id, secret)
	if errors.Is(err, directory.ErrBadCredentials) {
		err = check.Failed(ctx)
		var pgErr *pgconn.PgError
		if err == nil || (errors.As(err, &pgErr) && pgErr.Code == "23503") { // foreign_key_violation: there is no such tenant
			return nil, op.NewStatusError(oidc.ErrInvalidClient(), http.StatusUnauthorized)
		}
		return nil, s.refuse(st, rl.tenant, "cannot count the client authentication", err)
	}
	if err != nil {
		return nil, s.fail("cannot authenticate the client", rl.tenant, err)
	}
	if err := check.Succeeded(ctx); err != nil {
		return nil, s.fail("cannot count the client authentication", rl.tenant, err)
	}
	st.client = &found
	return &tokenClient{info: found}, nil
}

// publicClient returns the client if it is public and enabled. A public client
// has no secret, so it cannot be authenticated, and nothing is counted: it is
// the code or the refresh token that proves the request.
func (s *tokenServer) publicClient(ctx context.Context, rl realm, st *requestState, id string, withHeader bool) (op.Client, error) {
	refused := op.NewStatusError(oidc.ErrInvalidClient(), http.StatusUnauthorized)
	if withHeader {
		return nil, refused
	}
	found, err := directory.GetClient(ctx, s.pool, rl.tenant, id)
	if errors.Is(err, directory.ErrNotFound) {
		return nil, refused
	}
	if err != nil {
		return nil, s.fail("cannot read the client", rl.tenant, err)
	}
	if !found.Public || found.Disabled {
		return nil, refused
	}
	st.client = &found
	return &tokenClient{info: found}, nil
}

// refuse turns the error of the limiter into the answer. A limit that is
// reached is 429 with the time to wait, and any other error is a server error.
func (s *tokenServer) refuse(st *requestState, tenant, message string, err error) error {
	var limited *ratelimit.LimitedError
	if !errors.As(err, &limited) {
		return s.fail(message, tenant, err)
	}
	st.retryAfter = limited.Seconds()
	return op.NewStatusError(&oidc.Error{ErrorType: "too_many_attempts", Description: "too many attempts, try again later"}, http.StatusTooManyRequests)
}

// CodeExchange exchanges an authorization code for tokens. Everything that goes
// wrong after the code was used up leaves it used up, so a wrong verifier burns
// the code.
func (s *tokenServer) CodeExchange(ctx context.Context, r *op.ClientRequest[oidc.AccessTokenRequest]) (*op.Response, error) {
	rl, st := ctx.Value(realmKey{}).(realm), stateOf(ctx)
	client := r.Client.(*tokenClient).info
	check, err := s.limiter.Check(ctx, ratelimit.TokenCode, rl.tenant, ratelimit.Subjects{User: client.ID, Source: st.source})
	if err != nil {
		return nil, s.refuse(st, rl.tenant, "cannot count the code exchange", err)
	}
	defer check.Done()
	// refused counts a code that does not work, and gives the answer to it.
	refused := func() error {
		if err := check.Failed(ctx); err != nil {
			return s.refuse(st, rl.tenant, "cannot count the code exchange", err)
		}
		return oidc.ErrInvalidGrant()
	}
	code, err := s.codes.Redeem(ctx, rl.tenant, r.Data.Code)
	var reuse *ReuseError
	switch {
	case errors.As(err, &reuse):
		s.reused(ctx, rl.tenant, client, reuse.Code)
		return nil, refused()
	case errors.Is(err, ErrInvalidCode):
		return nil, refused()
	case err != nil:
		return nil, s.fail("cannot use the authorization code", rl.tenant, err)
	}
	if code.ClientID != client.ID || code.RedirectURI != r.Data.RedirectURI || !pkceOK(code.CodeChallenge, r.Data.CodeVerifier, client.RequiresPKCE()) {
		return nil, refused()
	}
	tokens, sid, err := s.sessions.StartInSSO(ctx, rl.tenant, rl.url, directory.User{ID: code.UserID}, client, client.TokenAudience(), code.SSOSessionID, code.Scopes, session.Login{Nonce: code.Nonce, AuthTime: code.AuthTime})
	if errors.Is(err, directory.ErrNotFound) { // the user or the sign-in session is gone
		return nil, refused()
	}
	if err != nil {
		return nil, s.fail("cannot start the session", rl.tenant, err)
	}
	if err := s.codes.Link(ctx, rl.tenant, r.Data.Code, sid); err != nil {
		// The code was presented again while this request ran, or the link
		// failed, without which a replay could not end the session. Nobody gets
		// the tokens, also if the caller has gone.
		if rerr := s.sessions.Revoke(context.WithoutCancel(ctx), rl.tenant, sid); rerr != nil {
			s.logger.Error("cannot end the session", "tenant", logsafe.Clean(rl.tenant), "error", rerr.Error())
		}
		if errors.Is(err, ErrCodeReused) {
			return nil, refused()
		}
		return nil, s.fail("cannot link the code to its session", rl.tenant, err)
	}
	if err := check.Succeeded(ctx); err != nil {
		s.logger.Error("cannot count the code exchange", "tenant", logsafe.Clean(rl.tenant), "error", err.Error())
	}
	return op.NewResponse(&oidc.AccessTokenResponse{
		AccessToken:  tokens.Access,
		IDToken:      tokens.ID,
		RefreshToken: tokens.Refresh,
		TokenType:    oidc.BearerToken,
		ExpiresIn:    uint64(token.AccessLifetime.Seconds()),
		Scope:        code.Scopes,
	}), nil
}

// reused ends the session that the first use of the code started, which stops
// its refresh tokens, and records the event. An access token that was issued
// stays valid until it expires.
func (s *tokenServer) reused(ctx context.Context, tenant string, client directory.Client, first Code) {
	target := audit.Target{Type: "client", ID: first.ClientID}
	if first.SessionID.Valid {
		target = audit.Target{Type: "session", ID: directory.UUIDString(first.SessionID)}
		if err := s.sessions.Revoke(ctx, tenant, first.SessionID); err != nil {
			s.logger.Error("cannot end the session of a reused code", "tenant", logsafe.Clean(tenant), "error", err.Error())
		}
	}
	s.audit.Record(ctx, audit.Event{
		Tenant: tenant, Action: "authorization.code_reuse_detect", Outcome: audit.Failure,
		Actor:   audit.Actor{Type: audit.Client, ID: client.ID, Realm: tenant},
		Target:  target,
		Details: map[string]any{"user": directory.UUIDString(first.UserID), "client": first.ClientID},
	})
}

// pkceOK checks the code verifier against the challenge of the authorization
// request. A request that had a challenge needs the verifier, whatever the
// client. A request without a challenge must come without a verifier, and a
// client that always needs PKCE cannot have one without a challenge.
func pkceOK(challenge, verifier string, required bool) bool {
	if challenge == "" {
		return verifier == "" && !required
	}
	if len(verifier) < minVerifier || len(verifier) > maxVerifier || !verifierChars(verifier) {
		return false
	}
	sum := sha256.Sum256([]byte(verifier))
	return subtle.ConstantTimeCompare([]byte(base64.RawURLEncoding.EncodeToString(sum[:])), []byte(challenge)) == 1
}

// RFC 7636 section 4.1: 43 to 128 characters of the unreserved set.
const (
	minVerifier = 43
	maxVerifier = 128
)

func verifierChars(v string) bool {
	for _, c := range []byte(v) {
		letter, digit := c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z', c >= '0' && c <= '9'
		if !letter && !digit && c != '-' && c != '.' && c != '_' && c != '~' {
			return false
		}
	}
	return true
}

// RefreshToken exchanges a refresh token for new tokens.
func (s *tokenServer) RefreshToken(ctx context.Context, r *op.ClientRequest[oidc.RefreshTokenRequest]) (*op.Response, error) {
	if r.Data.RefreshToken == "" {
		return nil, oidc.ErrInvalidRequest().WithDescription("refresh_token missing")
	}
	rl := ctx.Value(realmKey{}).(realm)
	client := r.Client.(*tokenClient).info
	tokens, err := s.sessions.Refresh(ctx, rl.tenant, rl.url, client, r.Data.RefreshToken, r.Data.Scopes...)
	var reuse *session.ReuseError
	if errors.As(err, &reuse) {
		// A stolen refresh token is the likely cause: worth a record.
		s.audit.Record(ctx, audit.Event{
			Tenant: rl.tenant, Action: "session.reuse_detect", Outcome: audit.Failure,
			Actor:   audit.Actor{Type: audit.Client, ID: client.ID, Realm: rl.tenant},
			Target:  audit.Target{Type: "session", ID: reuse.SessionID},
			Details: map[string]any{"user": reuse.UserID},
		})
	}
	if errors.Is(err, session.ErrInvalidScope) {
		return nil, oidc.ErrInvalidScope().WithDescription("a refresh keeps the scope of the session")
	}
	if errors.Is(err, session.ErrInvalidGrant) {
		return nil, oidc.ErrInvalidGrant()
	}
	if err != nil {
		return nil, s.fail("cannot refresh the tokens", rl.tenant, err)
	}
	return op.NewResponse(&oidc.AccessTokenResponse{
		AccessToken:  tokens.Access,
		RefreshToken: tokens.Refresh,
		IDToken:      tokens.ID,
		TokenType:    oidc.BearerToken,
		ExpiresIn:    uint64(token.AccessLifetime.Seconds()),
	}), nil
}

// Revocation ends the session of a refresh token of the client. Everything the
// client cannot revoke is answered like success, so that it learns nothing about
// tokens of others: a token that does not exist, one that has ended, and one of
// another client or tenant. An access token cannot be revoked, and the answer
// says so (RFC 7009 section 2.2.1).
func (s *tokenServer) Revocation(ctx context.Context, r *op.ClientRequest[oidc.RevocationRequest]) (*op.Response, error) {
	rl, st := ctx.Value(realmKey{}).(realm), stateOf(ctx)
	client := r.Client.(*tokenClient).info
	if _, err := s.limiter.Allow(ctx, ratelimit.TokenRevoke, rl.tenant, ratelimit.Subjects{User: client.ID, Source: st.source}); err != nil {
		return nil, s.refuse(st, rl.tenant, "cannot count the revocation", err)
	}
	// Refresh tokens are random strings without dots, access and ID tokens are
	// JWTs. The shape says nothing about whether a token is valid.
	if r.Data.TokenTypeHint == "access_token" || strings.Contains(r.Data.Token, ".") {
		return nil, &oidc.Error{ErrorType: "unsupported_token_type", Description: "access tokens cannot be revoked, they expire on their own"}
	}
	revoked, err := s.sessions.RevokeRefreshToken(ctx, rl.tenant, client, r.Data.Token)
	if err != nil {
		return nil, s.fail("cannot revoke the refresh token", rl.tenant, err)
	}
	switch {
	case revoked.Ended:
		s.audit.Record(ctx, revokeEvent(rl.tenant, client, revoked, audit.Success))
	case revoked.SessionID != "" && !revoked.Owned:
		// Someone presents a token of another client: worth a record.
		s.audit.Record(ctx, revokeEvent(rl.tenant, client, revoked, audit.Failure))
	}
	return op.NewResponse(nil), nil
}

func revokeEvent(tenant string, client directory.Client, revoked session.Revoked, outcome string) audit.Event {
	return audit.Event{
		Tenant: tenant, Action: "token.revoke", Outcome: outcome,
		Actor:   audit.Actor{Type: audit.Client, ID: client.ID, Realm: tenant},
		Target:  audit.Target{Type: "session", ID: revoked.SessionID},
		Details: map[string]any{"user": revoked.UserID, "kind": "refresh_token"},
	}
}

// JWTProfile refuses the one grant that skips VerifyClient.
func (s *tokenServer) JWTProfile(context.Context, *op.Request[oidc.JWTProfileGrantRequest]) (*op.Response, error) {
	return nil, oidc.ErrUnsupportedGrantType()
}

// ClientCredentialsExchange issues an access token for the client itself.
func (s *tokenServer) ClientCredentialsExchange(ctx context.Context, r *op.ClientRequest[oidc.ClientCredentialsRequest]) (*op.Response, error) {
	if len(r.Data.Scope) > 0 {
		return nil, oidc.ErrInvalidScope().WithDescription("a machine token takes its permissions from the client's roles")
	}
	iss := ctx.Value(realmKey{}).(realm)
	c := r.Client.(*tokenClient).info
	audience, err := c.AudienceFor(r.PostForm.Get("audience"))
	if err != nil {
		return nil, oidc.ErrInvalidTarget().WithDescription("the client may not request this audience")
	}
	access, err := directory.ClientAccess(ctx, s.pool, iss.tenant, c.ID)
	if err != nil {
		return nil, s.fail("cannot read the client's roles", iss.tenant, err)
	}
	if audience == directory.ManagementAudience {
		s.audit.Record(ctx, audit.Event{
			Tenant: iss.tenant, Action: "token.issue", Outcome: audit.Success,
			Actor: audit.Actor{Type: audit.Client, ID: c.ID, Realm: iss.tenant}, Target: audit.Target{Type: "client", ID: c.ID},
			Details: map[string]any{"audience": audience},
		})
	}
	settings, err := directory.GetSessionSettings(ctx, s.pool, iss.tenant)
	if err != nil {
		return nil, s.fail("cannot read the settings of the tenant", iss.tenant, err)
	}
	accessToken, err := s.issuer.Access(ctx, iss.tenant, iss.url, token.Access{
		Subject: c.ID, Audience: audience, ClientID: c.ID, Roles: access.Roles, Permissions: access.Permissions,
		RolesOnly: settings.RolesOnly(),
	})
	if err != nil {
		return nil, s.fail("cannot sign the access token", iss.tenant, err)
	}
	return op.NewResponse(&oidc.AccessTokenResponse{
		AccessToken: accessToken,
		TokenType:   oidc.BearerToken,
		ExpiresIn:   uint64(token.AccessLifetime.Seconds()),
	}), nil
}

// fail logs err and returns an answer that tells the client nothing about it.
func (s *tokenServer) fail(message, tenant string, err error) error {
	s.logger.Error(message, "tenant", logsafe.Clean(tenant), "error", err.Error())
	return &oidc.Error{ErrorType: oidc.ServerError}
}
