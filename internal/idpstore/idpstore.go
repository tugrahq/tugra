// Package idpstore keeps the settings of the identity providers (Google and
// Apple) of each tenant: the credentials of its application at the provider.
// The Google client secret and the Apple private key are encrypted with the
// encryption key, like the SMTP password.
package idpstore

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/tugrahq/tugra/internal/db/dbgen"
	"github.com/tugrahq/tugra/internal/directory"
	"github.com/tugrahq/tugra/internal/encrypt"
)

// The providers.
const (
	Google = "google"
	Apple  = "apple"
)

// The limits of the values, in bytes. The management API shows them in its
// description.
const (
	MaxClientID     = 255
	MaxClientSecret = 1024
	MaxPrivateKey   = 4096
	// MaxAdditionalClientIDs is how many more audiences a provider may have.
	MaxAdditionalClientIDs = 10
	// MaxDefaultRoles and MaxAllowedDomains are how many roles and domains a
	// provider may list.
	MaxDefaultRoles   = 20
	MaxAllowedDomains = 50
	// MaxAppleID is the longest team id or key id.
	MaxAppleID = 64
	// ClientIDPattern is what a client id of Google or a Services ID of Apple
	// is made of: printable ASCII without the space.
	ClientIDPattern = `^[\x21-\x7e]{1,255}$`
	// AppleIDPattern is what a team id and a key id of Apple are made of.
	AppleIDPattern = `^[A-Za-z0-9]{1,64}$`
	// DomainPattern is a domain of allowed_domains: lower-case ASCII labels
	// (an internationalized name is written in punycode), at least two of them.
	DomainPattern = `^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+$`
	// MaxDomain is the longest domain.
	MaxDomain = 253
)

var (
	appleID  = regexp.MustCompile(AppleIDPattern)
	clientID = regexp.MustCompile(ClientIDPattern)
	domain   = regexp.MustCompile(DomainPattern)
	roleID   = regexp.MustCompile(directory.RoleIDPattern)
)

// Config are the settings of one provider of one tenant, with the secrets in
// clear. It is what the sign-in flow reads (Effective) and what a write takes.
type Config struct {
	Provider string
	// ClientID is the client id of Google, or the Services ID of Apple.
	ClientID    string
	Enabled     bool
	AllowSignUp bool
	// AdditionalClientIDs are the other audiences that the ID token of a native
	// app may have: the Android and iOS client ids of Google, the bundle id of
	// an iOS app for Apple. They are used by the native sign-in only.
	AdditionalClientIDs []string
	// DefaultRoles are the ids of the roles that a user gets when a sign-in
	// with the provider creates it. They are not given to a user that exists.
	DefaultRoles []string
	// AllowedDomains, if there are any, limit every sign-in with the provider
	// to verified addresses of these domains, see Config.CheckDomain.
	AllowedDomains []string
	// ClientSecret is the Google client secret. Empty for Apple.
	ClientSecret []byte
	// TeamID, KeyID and PrivateKey (the PEM of the .p8 file) are Apple's. Empty for Google.
	TeamID, KeyID string
	PrivateKey    []byte
}

// Stored are the settings as they can be shown: no secret is part of them.
type Stored struct {
	Provider    string
	ClientID    string
	Enabled     bool
	AllowSignUp bool
	TeamID      string
	KeyID       string
	// AdditionalClientIDs see Config. Never nil.
	AdditionalClientIDs []string
	// DefaultRoles and AllowedDomains see Config. Never nil.
	DefaultRoles, AllowedDomains []string
	// ClientSecretSet and PrivateKeySet say that the secret is there.
	ClientSecretSet bool
	PrivateKeySet   bool
	// Locked means that the configuration file defines them.
	Locked bool
}

// Ref names a provider of a tenant.
type Ref struct{ Tenant, Provider string }

// Store keeps the settings in the database, secrets encrypted.
type Store struct {
	pool *pgxpool.Pool
	box  *encrypt.Box
}

// NewStore returns a Store that encrypts secrets with box.
func NewStore(pool *pgxpool.Pool, box *encrypt.Box) *Store { return &Store{pool: pool, box: box} }

// Valid reports whether name is a provider.
func Valid(name string) bool { return name == Google || name == Apple }

// use binds an encrypted secret to its row.
func use(tenant, provider string) string { return "idp_secret/" + tenant + "/" + provider }

func invalid(format string, args ...any) error {
	return fmt.Errorf("%w: %s", directory.ErrInvalid, fmt.Sprintf(format, args...))
}

type row = dbgen.GetIdentityProviderRow

func stored(r row) Stored {
	return Stored{
		Provider: r.Provider, ClientID: r.ClientID, Enabled: r.Enabled, AllowSignUp: r.AllowSignUp,
		TeamID: r.AppleTeamID, KeyID: r.AppleKeyID, AdditionalClientIDs: nonNil(r.AdditionalClientIds),
		DefaultRoles: nonNil(r.DefaultRoles), AllowedDomains: nonNil(r.AllowedDomains),
		ClientSecretSet: len(r.ClientSecret) > 0, PrivateKeySet: len(r.AppleKey) > 0, Locked: r.ConfigLocked,
	}
}

// Get returns the settings of the provider of the tenant, or
// directory.ErrNotFound.
func (s *Store) Get(ctx context.Context, tenant, provider string) (Stored, error) {
	if !Valid(provider) {
		return Stored{}, directory.ErrNotFound
	}
	r, err := dbgen.New(s.pool).GetIdentityProvider(ctx, dbgen.GetIdentityProviderParams{TenantID: tenant, Provider: provider})
	if errors.Is(err, pgx.ErrNoRows) {
		return Stored{}, directory.ErrNotFound
	}
	if err != nil {
		return Stored{}, err
	}
	return stored(r), nil
}

// List returns the providers of the tenant that have settings, in the order of
// their names.
func (s *Store) List(ctx context.Context, tenant string) ([]Stored, error) {
	rows, err := dbgen.New(s.pool).ListIdentityProviders(ctx, tenant)
	if err != nil {
		return nil, err
	}
	out := make([]Stored, len(rows))
	for i, r := range rows {
		out[i] = stored(row(r))
	}
	return out, nil
}

// Enabled returns the names of the providers that the tenant offers: enabled
// and complete, in the order of their names. It is what the sign-in page shows.
func (s *Store) Enabled(ctx context.Context, tenant string) ([]string, error) {
	return dbgen.New(s.pool).EnabledIdentityProviders(ctx, tenant)
}

// Effective returns the settings of the provider of the tenant with the
// secrets decrypted, or directory.ErrNotFound. It is for the sign-in flow. It
// does not say whether the provider is enabled: the caller checks Enabled. A
// secret that cannot be read is an error that does not repeat it.
func (s *Store) Effective(ctx context.Context, tenant, provider string) (Config, error) {
	if !Valid(provider) {
		return Config{}, directory.ErrNotFound
	}
	r, err := dbgen.New(s.pool).GetIdentityProvider(ctx, dbgen.GetIdentityProviderParams{TenantID: tenant, Provider: provider})
	if errors.Is(err, pgx.ErrNoRows) {
		return Config{}, directory.ErrNotFound
	}
	if err != nil {
		return Config{}, err
	}
	c := Config{
		Provider: r.Provider, ClientID: r.ClientID, Enabled: r.Enabled, AllowSignUp: r.AllowSignUp,
		TeamID: r.AppleTeamID, KeyID: r.AppleKeyID, AdditionalClientIDs: nonNil(r.AdditionalClientIds),
		DefaultRoles: nonNil(r.DefaultRoles), AllowedDomains: nonNil(r.AllowedDomains),
	}
	if c.ClientSecret, err = s.open(r.ClientSecret, tenant, provider); err != nil {
		return Config{}, err
	}
	if c.PrivateKey, err = s.open(r.AppleKey, tenant, provider); err != nil {
		return Config{}, err
	}
	return c, nil
}

func nonNil(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}

func (s *Store) open(sealed []byte, tenant, provider string) ([]byte, error) {
	if len(sealed) == 0 {
		return nil, nil
	}
	plain, err := s.box.Open(sealed, use(tenant, provider))
	if err != nil {
		return nil, fmt.Errorf("secret of the %s provider of %s: %w", provider, tenant, err)
	}
	return plain, nil
}

// validate checks a Config that is to be written. A secret that is left out is
// not an error here: whether it can stay depends on what is stored. No error
// repeats a secret.
func validate(c Config) error {
	if !Valid(c.Provider) {
		return invalid("provider is google or apple")
	}
	if !clientID.MatchString(c.ClientID) {
		return invalid("client_id is required: printable ASCII without spaces, at most %d characters", MaxClientID)
	}
	if err := checkAudiences(c); err != nil {
		return err
	}
	if err := checkPolicy(c); err != nil {
		return err
	}
	if c.Provider == Google {
		if c.TeamID != "" || c.KeyID != "" || len(c.PrivateKey) > 0 {
			return invalid("team_id, key_id and private_key are for apple")
		}
		return checkSecret(c.ClientSecret)
	}
	if len(c.ClientSecret) > 0 {
		return invalid("client_secret is for google")
	}
	if !appleID.MatchString(c.TeamID) || !appleID.MatchString(c.KeyID) {
		return invalid("team_id and key_id are required, letters and digits")
	}
	return checkKey(c.PrivateKey)
}

// checkAudiences checks the additional client ids: few, well formed and each
// once, and none of them the client id itself.
func checkAudiences(c Config) error {
	if len(c.AdditionalClientIDs) > MaxAdditionalClientIDs {
		return invalid("additional_client_ids has at most %d entries", MaxAdditionalClientIDs)
	}
	seen := map[string]bool{c.ClientID: true}
	for _, id := range c.AdditionalClientIDs {
		if !clientID.MatchString(id) {
			return invalid("additional_client_ids entries are printable ASCII without spaces, at most %d characters", MaxClientID)
		}
		if seen[id] {
			return invalid("additional_client_ids has an entry twice or the client_id itself")
		}
		seen[id] = true
	}
	return nil
}

// checkPolicy checks the roles and the domains: well formed, few, each once.
// That a role exists is checked where it can be (Put).
func checkPolicy(c Config) error {
	if len(c.DefaultRoles) > MaxDefaultRoles {
		return invalid("default_roles has at most %d entries", MaxDefaultRoles)
	}
	for i, r := range c.DefaultRoles {
		if !roleID.MatchString(r) {
			return invalid("default_roles entries are role ids")
		}
		if slices.Contains(c.DefaultRoles[:i], r) {
			return invalid("default_roles has an entry twice")
		}
	}
	if len(c.AllowedDomains) > MaxAllowedDomains {
		return invalid("allowed_domains has at most %d entries", MaxAllowedDomains)
	}
	for i, d := range c.AllowedDomains {
		if len(d) > MaxDomain || !domain.MatchString(d) {
			return invalid("allowed_domains entries are domains in lower case, such as example.com")
		}
		if slices.Contains(c.AllowedDomains[:i], d) {
			return invalid("allowed_domains has an entry twice")
		}
	}
	return nil
}

// DomainAllowed says whether a sign-in with these claims passes the domain
// list. With no list everyone passes. With a list the address has to be
// verified and its domain has to be in the list as it is: no subdomain matches
// its parent. For Google the hd claim, the Workspace domain of the account,
// has to be in the list too, and a token without it (a consumer account) is
// refused: the address alone does not say who controls the domain.
func (c Config) DomainAllowed(email string, verified bool, hostedDomain string) bool {
	if len(c.AllowedDomains) == 0 {
		return true
	}
	at := strings.LastIndexByte(email, '@')
	if !verified || at < 0 || !slices.Contains(c.AllowedDomains, strings.ToLower(email[at+1:])) {
		return false
	}
	return c.Provider != Google || (hostedDomain != "" && slices.Contains(c.AllowedDomains, hostedDomain))
}

// Validate checks settings that are to be written, as Put and Define do. A
// secret that is left out is not an error here. The error never repeats a
// secret.
func Validate(c Config) error { return validate(c) }

// checkSecret checks a secret that is given, not one that is kept.
func checkSecret(secret []byte) error {
	if len(secret) == 0 {
		return nil
	}
	if len(secret) > MaxClientSecret || !utf8.Valid(secret) || bytes.ContainsFunc(secret, unicode.IsControl) {
		return invalid("client_secret is not valid")
	}
	return nil
}

// checkKey checks the .p8 key of Apple, if there is one: a PKCS#8 PEM with an
// EC P-256 key. The error says only that it is not valid.
func checkKey(key []byte) error {
	if len(key) == 0 {
		return nil
	}
	if len(key) > MaxPrivateKey {
		return invalid("private_key is not valid")
	}
	block, _ := pem.Decode(key)
	if block == nil || block.Type != "PRIVATE KEY" {
		return invalid("private_key is not valid")
	}
	parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return invalid("private_key is not valid")
	}
	if ec, ok := parsed.(*ecdsa.PrivateKey); !ok || ec.Curve != elliptic.P256() {
		return invalid("private_key is not valid")
	}
	return nil
}

// sameIdentity says whether a stored row is the same application at the
// provider as c: the secret may then stay when the write leaves it out.
func sameIdentity(old *dbgen.LockIdentityProviderRow, c Config) bool {
	return old != nil && old.ClientID == c.ClientID && old.AppleTeamID == c.TeamID && old.AppleKeyID == c.KeyID
}

// seal returns the encrypted secrets to store: the ones that c gives, or the
// stored ones when the write leaves them out and the application at the
// provider stays the same, so that nobody can have a secret sent to an
// application of their choice without knowing it.
func (s *Store) seal(tenant string, c Config, old *dbgen.LockIdentityProviderRow) (secret, key []byte, err error) {
	secret, key = []byte{}, []byte{}
	switch {
	case c.Provider == Google && len(c.ClientSecret) > 0:
		secret = s.box.Seal(c.ClientSecret, use(tenant, c.Provider))
	case c.Provider == Apple && len(c.PrivateKey) > 0:
		key = s.box.Seal(c.PrivateKey, use(tenant, c.Provider))
	case sameIdentity(old, c) && c.Provider == Google && len(old.ClientSecret) > 0:
		secret = old.ClientSecret
	case sameIdentity(old, c) && c.Provider == Apple && len(old.AppleKey) > 0:
		key = old.AppleKey
	case c.Provider == Google:
		return nil, nil, invalid("client_secret is required, and again when client_id changes")
	default:
		return nil, nil, invalid("private_key is required, and again when client_id, team_id or key_id changes")
	}
	return secret, key, nil
}

// checkTenant refuses the system realm, which has no authorization endpoint
// and so no providers.
func checkTenant(tenant string) error {
	if tenant == directory.SystemTenant {
		return directory.ErrNotFound
	}
	return nil
}

// Put replaces the settings of the provider of the tenant. A secret that is
// left out stays if the application at the provider stays the same (client id,
// and for Apple the team id and the key id); else a new one is required. It
// returns directory.ErrManaged if the configuration file defines the provider.
func (s *Store) Put(ctx context.Context, tenant string, c Config) error {
	if err := checkTenant(tenant); err != nil {
		return err
	}
	if err := validate(c); err != nil {
		return err
	}
	return pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		q := dbgen.New(tx)
		if err := q.LockConfigShared(ctx); err != nil {
			return err
		}
		old, err := lock(ctx, q, tenant, c.Provider)
		if err != nil {
			return err
		}
		if old != nil && old.ConfigLocked {
			return directory.ErrManaged
		}
		if err := RolesExist(ctx, q, tenant, c.DefaultRoles); err != nil {
			return err
		}
		return s.write(ctx, q, tenant, c, old, false)
	})
}

// RolesExist returns ErrInvalid for the first role that the tenant does not have.
func RolesExist(ctx context.Context, q *dbgen.Queries, tenant string, roles []string) error {
	for _, r := range roles {
		if _, err := q.GetRole(ctx, dbgen.GetRoleParams{TenantID: tenant, ID: r}); errors.Is(err, pgx.ErrNoRows) {
			return invalid("default_roles: the role %q does not exist", r)
		} else if err != nil {
			return err
		}
	}
	return nil
}

func (s *Store) write(ctx context.Context, q *dbgen.Queries, tenant string, c Config, old *dbgen.LockIdentityProviderRow, locked bool) error {
	secret, key, err := s.seal(tenant, c, old)
	if err != nil {
		return err
	}
	err = q.SetIdentityProvider(ctx, dbgen.SetIdentityProviderParams{
		TenantID: tenant, Provider: c.Provider, Enabled: c.Enabled, ClientID: c.ClientID,
		ClientSecret: secret, AppleTeamID: c.TeamID, AppleKeyID: c.KeyID, AppleKey: key,
		AllowSignUp: c.AllowSignUp, ConfigLocked: locked, AdditionalClientIds: nonNil(c.AdditionalClientIDs),
		DefaultRoles: nonNil(c.DefaultRoles), AllowedDomains: nonNil(c.AllowedDomains),
	})
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) && pgErr.Code == "23503" { // foreign_key_violation: no such tenant
		return directory.ErrNotFound
	}
	return err
}

func lock(ctx context.Context, q *dbgen.Queries, tenant, provider string) (*dbgen.LockIdentityProviderRow, error) {
	old, err := q.LockIdentityProvider(ctx, dbgen.LockIdentityProviderParams{TenantID: tenant, Provider: provider})
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &old, nil
}

// Delete removes the settings of the provider of the tenant. It returns
// directory.ErrNotFound if there are none and directory.ErrManaged if the
// configuration file defines them.
func (s *Store) Delete(ctx context.Context, tenant, provider string) error {
	if !Valid(provider) {
		return directory.ErrNotFound
	}
	return pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		q := dbgen.New(tx)
		if err := q.LockConfigShared(ctx); err != nil {
			return err
		}
		old, err := lock(ctx, q, tenant, provider)
		if err != nil {
			return err
		}
		if old == nil {
			return directory.ErrNotFound
		}
		if old.ConfigLocked {
			return directory.ErrManaged
		}
		_, err = q.DeleteIdentityProvider(ctx, dbgen.DeleteIdentityProviderParams{TenantID: tenant, Provider: provider})
		return err
	})
}

// Define makes the settings of the provider of the tenant the ones of the
// configuration file and locks them, inside the transaction that applies the
// file. The file has to give the secret. It returns created, claimed, updated,
// or nothing if they are as they were.
func (s *Store) Define(ctx context.Context, q *dbgen.Queries, tenant string, c Config) (string, error) {
	if err := checkTenant(tenant); err != nil {
		return "", err
	}
	if err := validate(c); err != nil {
		return "", err
	}
	if len(c.ClientSecret) == 0 && len(c.PrivateKey) == 0 {
		return "", invalid("the secret is required in the configuration file")
	}
	action := "created"
	old, err := lock(ctx, q, tenant, c.Provider)
	if err != nil {
		return "", err
	}
	if old != nil {
		action = "claimed"
		if old.ConfigLocked {
			action = "updated"
			if s.same(tenant, old, c) {
				return "", nil
			}
		}
	}
	return action, s.write(ctx, q, tenant, c, old, true)
}

// same says whether the row holds c. A secret that cannot be read is not the
// same, so the file replaces it.
func (s *Store) same(tenant string, old *dbgen.LockIdentityProviderRow, c Config) bool {
	if old.ClientID != c.ClientID || old.Enabled != c.Enabled || old.AllowSignUp != c.AllowSignUp ||
		old.AppleTeamID != c.TeamID || old.AppleKeyID != c.KeyID ||
		!slices.Equal(nonNil(old.AdditionalClientIds), nonNil(c.AdditionalClientIDs)) ||
		!slices.Equal(nonNil(old.DefaultRoles), nonNil(c.DefaultRoles)) || !slices.Equal(nonNil(old.AllowedDomains), nonNil(c.AllowedDomains)) {
		return false
	}
	secret, err := s.open(old.ClientSecret, tenant, c.Provider)
	if err != nil || !bytes.Equal(secret, c.ClientSecret) {
		return false
	}
	key, err := s.open(old.AppleKey, tenant, c.Provider)
	return err == nil && bytes.Equal(key, c.PrivateKey)
}

// Locked returns the providers that the configuration file defined last time.
func Locked(ctx context.Context, q *dbgen.Queries) ([]Ref, error) {
	rows, err := q.LockedIdentityProviders(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]Ref, len(rows))
	for i, r := range rows {
		out[i] = Ref{Tenant: r.TenantID, Provider: r.Provider}
	}
	return out, nil
}

// Release unlocks a provider whose block left the file. It stays as it is.
func Release(ctx context.Context, q *dbgen.Queries, r Ref) error {
	return q.UnlockIdentityProvider(ctx, dbgen.UnlockIdentityProviderParams{TenantID: r.Tenant, Provider: r.Provider})
}

// Reencrypt encrypts the secrets that are under another key with the current
// one, and returns how many it moved. It is safe on every replica at once. A
// secret it cannot read stays as it is and is in the error.
func (s *Store) Reencrypt(ctx context.Context) (int, error) {
	q := dbgen.New(s.pool)
	rows, err := q.IdentityProviderSecretsToReencrypt(ctx, s.box.CurrentPrefix())
	if err != nil {
		return 0, err
	}
	moved := 0
	var failed []error
	for _, r := range rows {
		secret, err := s.open(r.ClientSecret, r.TenantID, r.Provider)
		if err != nil {
			failed = append(failed, err)
			continue
		}
		key, err := s.open(r.AppleKey, r.TenantID, r.Provider)
		if err != nil {
			failed = append(failed, err)
			continue
		}
		next := dbgen.ReencryptIdentityProviderSecretsParams{
			TenantID: r.TenantID, Provider: r.Provider, ClientSecret: []byte{}, AppleKey: []byte{},
			PreviousClientSecret: r.ClientSecret, PreviousAppleKey: r.AppleKey,
		}
		if secret != nil {
			next.ClientSecret = s.box.Seal(secret, use(r.TenantID, r.Provider))
			moved++
		}
		if key != nil {
			next.AppleKey = s.box.Seal(key, use(r.TenantID, r.Provider))
			moved++
		}
		n, err := q.ReencryptIdentityProviderSecrets(ctx, next)
		if err != nil {
			return 0, err
		}
		if n == 0 {
			// Another replica or a write got there first.
			moved -= btoi(secret != nil) + btoi(key != nil)
		}
	}
	return moved, errors.Join(failed...)
}

func btoi(b bool) int {
	if b {
		return 1
	}
	return 0
}

// Pending counts the secrets that are not encrypted with the current key.
func (s *Store) Pending(ctx context.Context) (int64, error) {
	return dbgen.New(s.pool).CountIdentityProviderSecretsToReencrypt(ctx, s.box.CurrentPrefix())
}

// Name says what the store keeps encrypted, for messages.
func (s *Store) Name() string { return "identity provider secrets" }

// Unreadable counts the secrets that no configured encryption key can read.
func (s *Store) Unreadable(ctx context.Context) (int64, error) {
	return dbgen.New(s.pool).CountIdentityProviderSecretsUnderUnknownKey(ctx, s.box.Prefixes())
}
