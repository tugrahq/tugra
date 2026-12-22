// Package keys manages the signing keys of the tenants and the system realm.
package keys

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"errors"
	"fmt"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/tugrahq/tugra/internal/db/dbgen"
	"github.com/tugrahq/tugra/internal/encrypt"
)

const (
	bits = 2048
	// retention is how long a replaced key stays published, so that tokens it
	// signed stay verifiable. It has to exceed the longest token lifetime.
	retention = 24 * time.Hour
)

// ErrNotFound reports a tenant that does not exist.
var ErrNotFound = errors.New("tenant not found")

// Key signs the tokens of one tenant.
type Key struct {
	ID      string
	Private *rsa.PrivateKey
}

// Store keeps signing keys in the database, private keys encrypted.
type Store struct {
	pool *pgxpool.Pool
	box  *encrypt.Box
}

// NewStore returns a Store that encrypts private keys with box.
func NewStore(pool *pgxpool.Pool, box *encrypt.Box) *Store {
	return &Store{pool: pool, box: box}
}

// Signing returns the key that signs for tenant and creates the first one.
func (s *Store) Signing(ctx context.Context, tenant string) (Key, error) {
	q := dbgen.New(s.pool)
	row, err := q.ActiveSigningKey(ctx, tenant)
	if errors.Is(err, pgx.ErrNoRows) {
		if err := s.create(ctx, q, tenant); err != nil {
			return Key{}, err
		}
		row, err = q.ActiveSigningKey(ctx, tenant)
	}
	if err != nil {
		return Key{}, err
	}
	der, err := s.box.Open(row.PrivateKey, use(tenant, row.Kid))
	if err != nil {
		return Key{}, fmt.Errorf("signing key %s of %s: %w", row.Kid, tenant, err)
	}
	private, err := x509.ParsePKCS8PrivateKey(der)
	if err != nil {
		return Key{}, fmt.Errorf("signing key %s of %s: %w", row.Kid, tenant, err)
	}
	rsaKey, ok := private.(*rsa.PrivateKey)
	if !ok {
		return Key{}, fmt.Errorf("signing key %s of %s is not an RSA key", row.Kid, tenant)
	}
	return Key{ID: row.Kid, Private: rsaKey}, nil
}

// Public returns the keys that verify the tokens of tenant, newest first. It
// needs no private key.
func (s *Store) Public(ctx context.Context, tenant string) (jose.JSONWebKeySet, error) {
	q := dbgen.New(s.pool)
	params := dbgen.PublishedSigningKeysParams{TenantID: tenant, RetentionSeconds: retention.Seconds()}
	rows, err := q.PublishedSigningKeys(ctx, params)
	if err != nil {
		return jose.JSONWebKeySet{}, err
	}
	// A tenant publishes its key before it signs the first token.
	if len(rows) == 0 {
		if err := s.create(ctx, q, tenant); err != nil {
			return jose.JSONWebKeySet{}, err
		}
		if rows, err = q.PublishedSigningKeys(ctx, params); err != nil {
			return jose.JSONWebKeySet{}, err
		}
	}
	set := jose.JSONWebKeySet{Keys: make([]jose.JSONWebKey, 0, len(rows))}
	for _, row := range rows {
		public, err := x509.ParsePKIXPublicKey(row.PublicKey)
		if err != nil {
			return jose.JSONWebKeySet{}, fmt.Errorf("signing key %s of %s: %w", row.Kid, tenant, err)
		}
		set.Keys = append(set.Keys, jose.JSONWebKey{Key: public, KeyID: row.Kid, Algorithm: string(jose.RS256), Use: "sig"})
	}
	return set, nil
}

// Rotate makes a new key sign for tenant. The old key stays published for a
// day, and keys retired longer ago are deleted.
func (s *Store) Rotate(ctx context.Context, tenant string) error {
	return pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		q := dbgen.New(tx)
		if _, err := q.LockTenant(ctx, tenant); errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		} else if err != nil {
			return err
		}
		if err := q.RetireSigningKey(ctx, tenant); err != nil {
			return err
		}
		expired := dbgen.DeleteExpiredSigningKeysParams{TenantID: tenant, RetentionSeconds: retention.Seconds()}
		if err := q.DeleteExpiredSigningKeys(ctx, expired); err != nil {
			return err
		}
		return s.create(ctx, q, tenant)
	})
}

// DeleteExpired deletes the keys of every tenant that were retired longer ago
// than the retention. They are not published any more, so no token needs them.
func (s *Store) DeleteExpired(ctx context.Context) error {
	_, err := dbgen.New(s.pool).PurgeExpiredSigningKeys(ctx, retention.Seconds())
	return err
}

// Reencrypt encrypts the private keys of every tenant that are under another
// key with the current one, and returns how many it moved. It is safe on every
// replica at once. A key it cannot read stays as it is and is in the error.
func (s *Store) Reencrypt(ctx context.Context) (int, error) {
	q := dbgen.New(s.pool)
	rows, err := q.SigningKeysToReencrypt(ctx, s.box.CurrentPrefix())
	if err != nil {
		return 0, err
	}
	moved := 0
	var failed []error
	for _, row := range rows {
		bound := use(row.TenantID, row.Kid)
		der, err := s.box.Open(row.PrivateKey, bound)
		if err != nil {
			failed = append(failed, fmt.Errorf("signing key %s of %s: %w", row.Kid, row.TenantID, err))
			continue
		}
		n, err := q.ReencryptSigningKey(ctx, dbgen.ReencryptSigningKeyParams{
			TenantID: row.TenantID, Kid: row.Kid, Previous: row.PrivateKey, PrivateKey: s.box.Seal(der, bound),
		})
		if err != nil {
			return moved, err
		}
		moved += int(n)
	}
	return moved, errors.Join(failed...)
}

// Pending counts the private keys that are not encrypted with the current key.
func (s *Store) Pending(ctx context.Context) (int64, error) {
	return dbgen.New(s.pool).CountSigningKeysToReencrypt(ctx, s.box.CurrentPrefix())
}

// Name says what the store keeps encrypted, for messages.
func (s *Store) Name() string { return "signing keys" }

// Unreadable counts the private keys that no configured encryption key can
// read.
func (s *Store) Unreadable(ctx context.Context) (int64, error) {
	return dbgen.New(s.pool).CountSigningKeysUnderUnknownKey(ctx, s.box.Prefixes())
}

// create adds a signing key, unless the tenant already has one.
func (s *Store) create(ctx context.Context, q *dbgen.Queries, tenant string) error {
	exists, err := q.TenantExists(ctx, tenant)
	if err != nil {
		return err
	}
	if !exists {
		return ErrNotFound
	}
	private, err := rsa.GenerateKey(rand.Reader, bits)
	if err != nil {
		return err
	}
	privateDER, err := x509.MarshalPKCS8PrivateKey(private)
	if err != nil {
		return err
	}
	publicDER, err := x509.MarshalPKIXPublicKey(&private.PublicKey)
	if err != nil {
		return err
	}
	kid := rand.Text()
	return q.CreateSigningKey(ctx, dbgen.CreateSigningKeyParams{
		TenantID:   tenant,
		Kid:        kid,
		PrivateKey: s.box.Seal(privateDER, use(tenant, kid)),
		PublicKey:  publicDER,
	})
}

// use binds an encrypted private key to its row.
func use(tenant, kid string) string { return "signing_key/" + tenant + "/" + kid }
