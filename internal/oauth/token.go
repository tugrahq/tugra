// Package oauth holds the OAuth 2.0 endpoints. It is the only package that uses
// github.com/zitadel/oidc, which parses requests and writes responses.
package oauth

import (
	"context"
	"errors"
	"log/slog"
	"net/http"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/zitadel/oidc/v3/pkg/oidc"
	"github.com/zitadel/oidc/v3/pkg/op"

	"github.com/tugrahq/tugra/internal/audit"
	"github.com/tugrahq/tugra/internal/directory"
	"github.com/tugrahq/tugra/internal/session"
	"github.com/tugrahq/tugra/internal/token"
)

const (
	// TokenPath is the token endpoint below an issuer.
	TokenPath = "/oauth/token"

	maxRequest = 64 << 10
)

// TokenEndpoint issues tokens for every issuer.
type TokenEndpoint struct {
	handler http.Handler
}

// NewTokenEndpoint returns the token endpoint.
func NewTokenEndpoint(pool *pgxpool.Pool, issuer *token.Issuer, sessions *session.Service, recorder *audit.Recorder, logger *slog.Logger) *TokenEndpoint {
	s := &tokenServer{pool: pool, issuer: issuer, sessions: sessions, audit: recorder, logger: logger}
	endpoints := op.Endpoints{Token: op.NewEndpoint(TokenPath)}
	// Browsers have no business here: no client that may call it is public, so
	// cross-origin requests are not allowed.
	return &TokenEndpoint{handler: op.RegisterServer(s, endpoints, op.WithServerCORSOptions(nil))}
}

type realm struct{ tenant, url string }

type realmKey struct{}

// Serve answers a token request for the issuer of tenant at issuerURL. The
// request path has to end in TokenPath.
func (e *TokenEndpoint) Serve(w http.ResponseWriter, r *http.Request, tenant, issuerURL string) {
	// RFC 6749 section 5.1.
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
	if r.URL.RawQuery != "" {
		op.WriteError(w, r, oidc.ErrInvalidRequest().WithDescription("parameters belong in the request body"), nil)
		return
	}
	if _, _, ok := r.BasicAuth(); ok {
		w = &challenge{w}
	}
	r = r.Clone(context.WithValue(r.Context(), realmKey{}, realm{tenant, issuerURL}))
	r.URL.Path, r.URL.RawPath = TokenPath, ""
	r.Body = http.MaxBytesReader(w, r.Body, maxRequest)
	e.handler.ServeHTTP(w, r)
}

// challenge names the authentication scheme when a client that used the
// Authorization header is refused (RFC 6749 section 5.2).
type challenge struct{ http.ResponseWriter }

func (c *challenge) WriteHeader(status int) {
	if status == http.StatusUnauthorized {
		c.Header().Set("WWW-Authenticate", `Basic realm="tugra"`)
	}
	c.ResponseWriter.WriteHeader(status)
}

type tokenServer struct {
	op.UnimplementedServer
	pool     *pgxpool.Pool
	issuer   *token.Issuer
	sessions *session.Service
	audit    *audit.Recorder
	logger   *slog.Logger
}

// confidentialClient is what the library sees of a client. The client_credentials
// route calls only the methods below; the rest of op.Client is not there.
type confidentialClient struct {
	op.Client // nil
	info      directory.Client
}

func (c *confidentialClient) GetID() string { return c.info.ID }

// AuthMethod only has to be other than none: the secret is already verified.
func (*confidentialClient) AuthMethod() oidc.AuthMethod { return oidc.AuthMethodBasic }

func (c *confidentialClient) GrantTypes() []oidc.GrantType {
	grants := make([]oidc.GrantType, len(c.info.Grants))
	for i, g := range c.info.Grants {
		grants[i] = oidc.GrantType(g)
	}
	return grants
}

// VerifyClient authenticates the client of a token request.
func (s *tokenServer) VerifyClient(ctx context.Context, r *op.Request[op.ClientCredentials]) (op.Client, error) {
	if grant := oidc.GrantType(r.Form.Get("grant_type")); grant != oidc.GrantTypeClientCredentials && grant != oidc.GrantTypeRefreshToken {
		return nil, oidc.ErrUnsupportedGrantType()
	}
	iss := ctx.Value(realmKey{}).(realm)
	found, err := directory.AuthenticateClient(ctx, s.pool, iss.tenant, r.Data.ClientID, r.Data.ClientSecret)
	if errors.Is(err, directory.ErrBadCredentials) {
		return nil, op.NewStatusError(oidc.ErrInvalidClient(), http.StatusUnauthorized)
	}
	if err != nil {
		return nil, s.fail("cannot authenticate the client", iss.tenant, err)
	}
	return &confidentialClient{info: found}, nil
}

// RefreshToken exchanges a refresh token for new tokens.
func (s *tokenServer) RefreshToken(ctx context.Context, r *op.ClientRequest[oidc.RefreshTokenRequest]) (*op.Response, error) {
	if len(r.Data.Scopes) > 0 {
		return nil, oidc.ErrInvalidScope().WithDescription("a refresh keeps the scope of the session")
	}
	if r.Data.RefreshToken == "" {
		return nil, oidc.ErrInvalidRequest().WithDescription("refresh_token missing")
	}
	rl := ctx.Value(realmKey{}).(realm)
	client := r.Client.(*confidentialClient).info
	tokens, err := s.sessions.Refresh(ctx, rl.tenant, rl.url, client, r.Data.RefreshToken)
	var reuse *session.ReuseError
	if errors.As(err, &reuse) {
		// A stolen refresh token is the likely cause: worth a record.
		s.audit.Record(ctx, audit.Event{
			Tenant: rl.tenant, Action: "session.reuse_detected", Outcome: audit.Failure,
			Actor:   audit.Actor{Type: audit.Client, ID: client.ID, Realm: rl.tenant},
			Target:  audit.Target{Type: "session", ID: reuse.SessionID},
			Details: map[string]any{"user": reuse.UserID},
		})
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
		TokenType:    oidc.BearerToken,
		ExpiresIn:    uint64(token.AccessLifetime.Seconds()),
	}), nil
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
	c := r.Client.(*confidentialClient).info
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
	accessToken, err := s.issuer.Access(ctx, iss.tenant, iss.url, token.Access{
		Subject: c.ID, Audience: audience, ClientID: c.ID, Roles: access.Roles, Permissions: access.Permissions,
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
	s.logger.Error(message, "tenant", tenant, "error", err.Error())
	return &oidc.Error{ErrorType: oidc.ServerError}
}
