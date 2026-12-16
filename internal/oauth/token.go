// Package oauth holds the OAuth 2.0 endpoints. It is the only package that uses
// github.com/zitadel/oidc, which parses requests and writes responses.
package oauth

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/zitadel/oidc/v3/pkg/oidc"
	"github.com/zitadel/oidc/v3/pkg/op"

	"github.com/tugrahq/tugra/internal/directory"
	"github.com/tugrahq/tugra/internal/keys"
)

const (
	// TokenPath is the token endpoint below an issuer.
	TokenPath = "/oauth/token"

	accessTokenLifetime = 10 * time.Minute
	maxRequest          = 64 << 10
)

// TokenEndpoint issues tokens for every issuer.
type TokenEndpoint struct {
	handler http.Handler
}

// NewTokenEndpoint returns the token endpoint.
func NewTokenEndpoint(pool *pgxpool.Pool, signingKeys *keys.Store, logger *slog.Logger) *TokenEndpoint {
	s := &tokenServer{pool: pool, keys: signingKeys, logger: logger}
	endpoints := op.Endpoints{Token: op.NewEndpoint(TokenPath)}
	// Browsers have no business here: no client that may call it is public, so
	// cross-origin requests are not allowed.
	return &TokenEndpoint{handler: op.RegisterServer(s, endpoints, op.WithServerCORSOptions(nil))}
}

type issuer struct{ tenant, url string }

type issuerKey struct{}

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
	r = r.Clone(context.WithValue(r.Context(), issuerKey{}, issuer{tenant, issuerURL}))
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
	pool   *pgxpool.Pool
	keys   *keys.Store
	logger *slog.Logger
}

// machineClient is what the library sees of a client. The client_credentials
// route calls only the methods below; the rest of op.Client is not there.
type machineClient struct {
	op.Client // nil
	info      directory.Client
}

func (c *machineClient) GetID() string { return c.info.ID }

// AuthMethod only has to be other than none: the secret is already verified.
func (*machineClient) AuthMethod() oidc.AuthMethod { return oidc.AuthMethodBasic }

func (c *machineClient) GrantTypes() []oidc.GrantType {
	grants := make([]oidc.GrantType, len(c.info.Grants))
	for i, g := range c.info.Grants {
		grants[i] = oidc.GrantType(g)
	}
	return grants
}

// VerifyClient authenticates the client of a token request.
func (s *tokenServer) VerifyClient(ctx context.Context, r *op.Request[op.ClientCredentials]) (op.Client, error) {
	if grant := oidc.GrantType(r.Form.Get("grant_type")); grant != oidc.GrantTypeClientCredentials {
		return nil, oidc.ErrUnsupportedGrantType()
	}
	iss := ctx.Value(issuerKey{}).(issuer)
	found, err := directory.AuthenticateClient(ctx, s.pool, iss.tenant, r.Data.ClientID, r.Data.ClientSecret)
	if errors.Is(err, directory.ErrBadCredentials) {
		return nil, op.NewStatusError(oidc.ErrInvalidClient(), http.StatusUnauthorized)
	}
	if err != nil {
		return nil, s.fail("cannot authenticate the client", iss.tenant, err)
	}
	return &machineClient{info: found}, nil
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
	iss := ctx.Value(issuerKey{}).(issuer)
	c := r.Client.(*machineClient).info
	access, err := directory.ClientAccess(ctx, s.pool, iss.tenant, c.ID)
	if err != nil {
		return nil, s.fail("cannot read the client's roles", iss.tenant, err)
	}
	now := time.Now()
	token, err := s.sign(ctx, iss.tenant, map[string]any{
		"iss":         iss.url,
		"sub":         c.ID,
		"aud":         c.TokenAudience(),
		"client_id":   c.ID,
		"jti":         rand.Text(),
		"iat":         now.Unix(),
		"exp":         now.Add(accessTokenLifetime).Unix(),
		"roles":       list(access.Roles),
		"permissions": list(access.Permissions),
	})
	if err != nil {
		return nil, s.fail("cannot sign the access token", iss.tenant, err)
	}
	return op.NewResponse(&oidc.AccessTokenResponse{
		AccessToken: token,
		TokenType:   oidc.BearerToken,
		ExpiresIn:   uint64(accessTokenLifetime.Seconds()),
	}), nil
}

// sign returns claims as an access token of the RFC 9068 profile.
func (s *tokenServer) sign(ctx context.Context, tenant string, claims map[string]any) (string, error) {
	key, err := s.keys.Signing(ctx, tenant)
	if err != nil {
		return "", err
	}
	signer, err := jose.NewSigner(
		jose.SigningKey{Algorithm: jose.RS256, Key: jose.JSONWebKey{Key: key.Private, KeyID: key.ID}},
		(&jose.SignerOptions{}).WithType("at+jwt"))
	if err != nil {
		return "", err
	}
	payload, err := json.Marshal(claims)
	if err != nil {
		return "", err
	}
	signed, err := signer.Sign(payload)
	if err != nil {
		return "", err
	}
	return signed.CompactSerialize()
}

// fail logs err and returns an answer that tells the client nothing about it.
func (s *tokenServer) fail(message, tenant string, err error) error {
	s.logger.Error(message, "tenant", tenant, "error", err.Error())
	return &oidc.Error{ErrorType: oidc.ServerError}
}

// list turns no entries into an empty JSON array instead of null.
func list(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}
