package directory

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/tugrahq/tugra/internal/db/dbgen"
)

// Grants a client can hold.
const (
	GrantAuthorizationCode = "authorization_code"
	GrantRefreshToken      = "refresh_token"
	GrantClientCredentials = "client_credentials"
	GrantDirectSignIn      = "direct_sign_in"
)

// ManagementAudience is the audience of the management API. Only the
// management_api setting leads to it, so no client may claim it otherwise.
const ManagementAudience = "tugra"

const (
	maxAudience = 255
	// Secrets are stored as a plain SHA-256 hash, which is safe only for long
	// random values. A password-style hash would cost 19 MiB per token request.
	minSecret = 32
	maxSecret = 512
)

var (
	// ErrTooManySecrets reports a client that already has two secrets.
	ErrTooManySecrets = errors.New("the client already has two secrets")
	// ErrAudienceNotAllowed reports an audience that a client may not request.
	ErrAudienceNotAllowed = errors.New("the client may not request this audience")
	// ErrBadCredentials covers every reason a client fails to authenticate.
	ErrBadCredentials = errors.New("invalid client credentials")
)

// Client is an application registered in a tenant.
type Client struct {
	ID, Name, Audience              string
	Grants                          []string
	Public, ManagementAPI, Disabled bool
	// The settings for OpenID Connect. Redirect URIs are compared exactly (see
	// RedirectURIAllowed). Scopes are the ones the client may request. A client
	// with LoginURL sends the browser there to sign in, and LoginClient is the
	// confidential client of the same tenant that completes the sign-in.
	RedirectURIs, PostLogoutRedirectURIs, Scopes []string
	LoginURL, LoginClient                        string
	// BackchannelLogoutURI is where Tugra posts a logout token when a session of
	// the client ends (OpenID Connect Back-Channel Logout 1.0). Empty means the
	// client is not told. BackchannelLogoutSessionRequired is the flag of the same
	// name in the specification, which the client's library may need; the token
	// carries the sid claim in any case.
	BackchannelLogoutURI             string
	BackchannelLogoutSessionRequired bool
	// RequireConsent says that a user has to agree, on a page of Tugra, before
	// the client gets tokens for them.
	RequireConsent bool
	// Kind is KindOIDC or KindSAML. Only the management API reads a client of
	// any kind; GetClient and every other read of the OAuth paths see KindOIDC
	// only, so a SAML client cannot get a token or sign in with OpenID Connect.
	Kind string
}

// The kinds of a client.
const (
	KindOIDC = "oidc"
	KindSAML = "saml"
)

func clientOf(row dbgen.Client) Client {
	return Client{
		ID: row.ID, Name: row.Name, Audience: row.Audience, Grants: row.Grants,
		Public: row.Public, ManagementAPI: row.ManagementApi, Disabled: row.Disabled,
		RedirectURIs: row.RedirectUris, PostLogoutRedirectURIs: row.PostLogoutRedirectUris, Scopes: row.Scopes,
		LoginURL: row.LoginUrl, LoginClient: row.LoginClient,
		BackchannelLogoutURI: row.BackchannelLogoutUri, BackchannelLogoutSessionRequired: row.BackchannelLogoutSessionRequired,
		RequireConsent: row.RequireConsent,
		Kind:           row.Kind,
	}
}

// TokenAudience is the aud claim of the client's access tokens.
func (c Client) TokenAudience() string {
	if c.Audience == "" {
		return c.ID
	}
	return c.Audience
}

// AudienceFor returns the audience of a token that the client requests. An empty
// request means the client's own audience. The management audience needs
// management_api.
func (c Client) AudienceFor(requested string) (string, error) {
	switch {
	case requested == "":
		return c.TokenAudience(), nil
	case requested == ManagementAudience && c.ManagementAPI:
		return ManagementAudience, nil
	case requested == c.TokenAudience():
		return requested, nil
	}
	return "", ErrAudienceNotAllowed
}

// NewSecret returns a random client secret.
func NewSecret() string {
	b := make([]byte, 32)
	_, _ = rand.Read(b) // never fails since Go 1.24
	return base64.RawURLEncoding.EncodeToString(b)
}

// CreateClient registers a client in a tenant.
func CreateClient(ctx context.Context, pool *pgxpool.Pool, tenantID string, client Client) error {
	c, err := client.normalizedIn(tenantID)
	if err != nil {
		return err
	}
	return created(pgx.BeginFunc(ctx, pool, func(tx pgx.Tx) error {
		q := dbgen.New(tx)
		if err := checkLoginClient(ctx, q, tenantID, c); err != nil {
			return err
		}
		return q.CreateClient(ctx, createParams(tenantID, c))
	}))
}

func createParams(tenantID string, c Client) dbgen.CreateClientParams {
	return dbgen.CreateClientParams{
		TenantID: tenantID, ID: c.ID, Name: c.Name, Public: c.Public, Grants: c.Grants,
		ManagementApi: c.ManagementAPI, Audience: c.Audience, Disabled: c.Disabled,
		RedirectUris: c.RedirectURIs, PostLogoutRedirectUris: c.PostLogoutRedirectURIs, Scopes: c.Scopes,
		LoginUrl: c.LoginURL, LoginClient: c.LoginClient,
		BackchannelLogoutUri: c.BackchannelLogoutURI, BackchannelLogoutSessionRequired: c.BackchannelLogoutSessionRequired,
		RequireConsent: c.RequireConsent,
	}
}

// checkLoginClient requires that the login client of c is a confidential
// client of the tenant.
func checkLoginClient(ctx context.Context, q *dbgen.Queries, tenantID string, c Client) error {
	if c.LoginClient == "" {
		return nil
	}
	public, err := q.ClientIsPublic(ctx, dbgen.ClientIsPublicParams{TenantID: tenantID, ID: c.LoginClient})
	if errors.Is(err, pgx.ErrNoRows) {
		return fmt.Errorf("%w: login_client %q is not a client of this tenant", ErrInvalid, c.LoginClient)
	}
	if err != nil {
		return err
	}
	if public {
		return fmt.Errorf("%w: login_client %q must be a confidential client", ErrInvalid, c.LoginClient)
	}
	return nil
}

// GetClient returns a client of the tenant.
func GetClient(ctx context.Context, pool *pgxpool.Pool, tenantID, id string) (Client, error) {
	row, err := dbgen.New(pool).GetClient(ctx, dbgen.GetClientParams{TenantID: tenantID, ID: id})
	if err != nil {
		return Client{}, translate(err)
	}
	return clientOf(row), nil
}

// GetClientAnyKind returns a client of the tenant of any kind. It is the one
// generic reader and it is for the management API: an OAuth path uses GetClient,
// which does not find a SAML client (a test lists every read of the table).
func GetClientAnyKind(ctx context.Context, pool *pgxpool.Pool, tenantID, id string) (Client, error) {
	row, err := dbgen.New(pool).GetClientAnyKind(ctx, dbgen.GetClientAnyKindParams{TenantID: tenantID, ID: id})
	if err != nil {
		return Client{}, translate(err)
	}
	return clientOf(row), nil
}

// UpdateClient replaces the settings of a client. A client that has secrets or
// roles cannot become public.
func UpdateClient(ctx context.Context, pool *pgxpool.Pool, tenantID string, client Client) error {
	c, err := client.normalizedIn(tenantID)
	if err != nil {
		return err
	}
	err = mutate(ctx, pool, tenantID, KindClient, c.ID, func(q *dbgen.Queries) error {
		if err := checkLoginClient(ctx, q, tenantID, c); err != nil {
			return err
		}
		if c.Public {
			if err := notLoginClient(ctx, q, tenantID, c.ID); err != nil {
				return err
			}
		}
		return affected(q.UpdateClient(ctx, dbgen.UpdateClientParams{
			TenantID: tenantID, ID: c.ID, Name: c.Name, Public: c.Public, Grants: c.Grants,
			ManagementApi: c.ManagementAPI, Audience: c.Audience, Disabled: c.Disabled,
			RedirectUris: c.RedirectURIs, PostLogoutRedirectUris: c.PostLogoutRedirectURIs, Scopes: c.Scopes,
			LoginUrl: c.LoginURL, LoginClient: c.LoginClient,
			BackchannelLogoutUri: c.BackchannelLogoutURI, BackchannelLogoutSessionRequired: c.BackchannelLogoutSessionRequired,
			RequireConsent: c.RequireConsent,
		}))
	})
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) && pgErr.Code == "23503" { // foreign_key_violation
		return fmt.Errorf("%w: remove the secrets and roles before making the client public", ErrInvalid)
	}
	return err
}

// IsLoginClient reports whether another client of the tenant names id as its
// login_client.
func IsLoginClient(ctx context.Context, pool *pgxpool.Pool, tenantID, id string) (bool, error) {
	return dbgen.New(pool).ClientIsLoginClient(ctx, dbgen.ClientIsLoginClientParams{TenantID: tenantID, LoginClient: id})
}

// notLoginClient refuses a change that would leave another client without its
// login client.
func notLoginClient(ctx context.Context, q *dbgen.Queries, tenantID, id string) error {
	used, err := q.ClientIsLoginClient(ctx, dbgen.ClientIsLoginClientParams{TenantID: tenantID, LoginClient: id})
	if err != nil {
		return err
	}
	if used {
		return fmt.Errorf("%w: another client has %q as its login_client", ErrInvalid, id)
	}
	return nil
}

// ValidateSecret checks the length of a client secret.
func ValidateSecret(secret string) error {
	if len(secret) < minSecret || len(secret) > maxSecret {
		return fmt.Errorf("%w: a client secret needs %d to %d random characters", ErrInvalid, minSecret, maxSecret)
	}
	return nil
}

// Validate checks the id, name, audience, grants and the settings for OpenID
// Connect of a client.
func (c Client) Validate() error {
	_, err := c.normalized()
	return err
}

// Normalized returns the client as it is stored: lists sorted and without
// duplicates. It fails for a client that is not valid.
func (c Client) Normalized() (Client, error) { return c.normalized() }

// ValidateIn is Validate for a client of the tenant.
func (c Client) ValidateIn(tenantID string) error {
	_, err := c.normalizedIn(tenantID)
	return err
}

// normalizedIn is normalized for a client of the tenant. The system realm has
// no sign-in pages, so its clients have no settings for OpenID Connect.
func (c Client) normalizedIn(tenantID string) (Client, error) {
	if tenantID == SystemTenant && (c.HasOpenIDSettings() || c.LoginClient != "") {
		return c, fmt.Errorf("%w: a client of the system realm has no settings for OpenID Connect", ErrInvalid)
	}
	return c.normalized()
}

func (c Client) normalized() (Client, error) {
	if !roleID.MatchString(c.ID) || c.ID == ManagementAudience {
		return c, fmt.Errorf("%w: client id %q: 1 to 64 lower case letters, digits and inner _.-, and not %q", ErrInvalid, c.ID, ManagementAudience)
	}
	if utf8.RuneCountInString(c.Name) > maxName || strings.ContainsFunc(c.Name, unicode.IsControl) {
		return c, fmt.Errorf("%w: the name has more than %d characters or contains control characters", ErrInvalid, maxName)
	}
	invalid := func(r rune) bool { return unicode.IsSpace(r) || unicode.IsControl(r) }
	if c.Audience == ManagementAudience || len(c.Audience) > maxAudience || strings.ContainsFunc(c.Audience, invalid) {
		return c, fmt.Errorf("%w: audience %q", ErrInvalid, c.Audience)
	}
	c.Grants = slices.Compact(slices.Sorted(slices.Values(c.Grants)))
	if c.Grants == nil {
		c.Grants = []string{}
	}
	for _, grant := range c.Grants {
		switch grant {
		case GrantAuthorizationCode, GrantRefreshToken:
		case GrantClientCredentials, GrantDirectSignIn:
			if c.Public {
				return c, fmt.Errorf("%w: a public client cannot use %s", ErrInvalid, grant)
			}
		default:
			return c, fmt.Errorf("%w: unknown grant %q", ErrInvalid, grant)
		}
	}
	return c.normalizeOpenID()
}

// DeleteClient removes a client with its secrets and roles.
func DeleteClient(ctx context.Context, pool *pgxpool.Pool, tenantID, id string) error {
	return mutate(ctx, pool, tenantID, KindClient, id, func(q *dbgen.Queries) error {
		if err := notLoginClient(ctx, q, tenantID, id); err != nil {
			return err
		}
		return affected(q.DeleteClient(ctx, dbgen.DeleteClientParams{TenantID: tenantID, ID: id}))
	})
}

// withConfidentialClient runs fn while the client is locked. Public clients are
// rejected, because they have neither secrets nor roles.
func withConfidentialClient(ctx context.Context, pool *pgxpool.Pool, tenantID, clientID string, fn func(*dbgen.Queries) error) error {
	return mutate(ctx, pool, tenantID, KindClient, clientID, func(q *dbgen.Queries) error {
		public, err := q.LockClient(ctx, dbgen.LockClientParams{TenantID: tenantID, ID: clientID})
		if err != nil {
			return translate(err)
		}
		if public {
			return fmt.Errorf("%w: a public client has no secrets or roles", ErrInvalid)
		}
		return fn(q)
	})
}

// AddClientSecret stores another secret and returns the slot that identifies
// it. A client has two slots, so a secret can be replaced without downtime.
func AddClientSecret(ctx context.Context, pool *pgxpool.Pool, tenantID, clientID, secret string) (int16, error) {
	if err := ValidateSecret(secret); err != nil {
		return 0, err
	}
	var slot int16
	err := withConfidentialClient(ctx, pool, tenantID, clientID, func(q *dbgen.Queries) error {
		used, err := q.ClientSecrets(ctx, dbgen.ClientSecretsParams{TenantID: tenantID, ClientID: clientID})
		if err != nil {
			return err
		}
		if len(used) >= 2 {
			return ErrTooManySecrets
		}
		slot = 1
		if len(used) == 1 && used[0].Slot == 1 {
			slot = 2
		}
		hash := sha256.Sum256([]byte(secret))
		return q.AddClientSecret(ctx, dbgen.AddClientSecretParams{TenantID: tenantID, ClientID: clientID, Slot: slot, Hash: hash[:]})
	})
	return slot, err
}

// RemoveClientSecret deletes the secret in a slot.
func RemoveClientSecret(ctx context.Context, pool *pgxpool.Pool, tenantID, clientID string, slot int16) error {
	return mutate(ctx, pool, tenantID, KindClient, clientID, func(q *dbgen.Queries) error {
		return affected(q.RemoveClientSecret(ctx, dbgen.RemoveClientSecretParams{TenantID: tenantID, ClientID: clientID, Slot: slot}))
	})
}

// AuthenticateClient returns the client if it is enabled and the secret is one
// of its own.
func AuthenticateClient(ctx context.Context, pool *pgxpool.Pool, tenantID, clientID, secret string) (Client, error) {
	if !roleID.MatchString(clientID) {
		return Client{}, ErrBadCredentials
	}
	secrets, err := dbgen.New(pool).ClientSecrets(ctx, dbgen.ClientSecretsParams{TenantID: tenantID, ClientID: clientID})
	if err != nil {
		return Client{}, err
	}
	hash := sha256.Sum256([]byte(secret))
	if !slices.ContainsFunc(secrets, func(s dbgen.ClientSecretsRow) bool { return subtle.ConstantTimeCompare(s.Hash, hash[:]) == 1 }) {
		return Client{}, ErrBadCredentials
	}
	client, err := GetClient(ctx, pool, tenantID, clientID)
	if errors.Is(err, ErrNotFound) || client.Disabled {
		return Client{}, ErrBadCredentials
	}
	return client, err
}

// AssignClientRole gives a client a role. Repeating it changes nothing.
func AssignClientRole(ctx context.Context, pool *pgxpool.Pool, tenantID, clientID, roleID string) error {
	return withConfidentialClient(ctx, pool, tenantID, clientID, func(q *dbgen.Queries) error {
		err := q.AssignClientRole(ctx, dbgen.AssignClientRoleParams{TenantID: tenantID, ClientID: clientID, RoleID: roleID})
		if err != nil {
			return translate(err)
		}
		return nil
	})
}

// RemoveClientRole takes a role away from a client.
func RemoveClientRole(ctx context.Context, pool *pgxpool.Pool, tenantID, clientID, roleID string) error {
	return mutate(ctx, pool, tenantID, KindClient, clientID, func(q *dbgen.Queries) error {
		return affected(q.RemoveClientRole(ctx, dbgen.RemoveClientRoleParams{TenantID: tenantID, ClientID: clientID, RoleID: roleID}))
	})
}

// ClientAccess returns the roles of a client and the permissions they add up to.
func ClientAccess(ctx context.Context, pool *pgxpool.Pool, tenantID, clientID string) (Access, error) {
	var access Access
	err := pgx.BeginTxFunc(ctx, pool, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		q := dbgen.New(tx)
		if _, err := q.GetClient(ctx, dbgen.GetClientParams{TenantID: tenantID, ID: clientID}); err != nil {
			return translate(err)
		}
		var err error
		if access.Roles, err = q.ClientRoles(ctx, dbgen.ClientRolesParams{TenantID: tenantID, ClientID: clientID}); err != nil {
			return err
		}
		access.Permissions, err = q.ClientPermissions(ctx, dbgen.ClientPermissionsParams{TenantID: tenantID, ClientID: clientID})
		return err
	})
	return access, err
}
