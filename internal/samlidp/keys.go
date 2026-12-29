// Package samlidp is Tugra as a SAML 2.0 identity provider: the signing keys of
// a tenant and the registration of the applications (see docs/decisions.md,
// "SAML identity provider"). The XML that comes from outside is read by package
// saml; this package keeps what is stored.
package samlidp

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"fmt"
	"math/big"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/tugrahq/tugra/internal/db/dbgen"
	"github.com/tugrahq/tugra/internal/directory"
	"github.com/tugrahq/tugra/internal/encrypt"
	"github.com/tugrahq/tugra/internal/saml"
)

// The lifetimes of the signing keys.
const (
	// CertLifetime is how long a certificate is valid: 5 years.
	CertLifetime = 5 * 365 * 24 * time.Hour
	// Overlap is how long a retired certificate stays in the metadata. It is
	// publication only: one certificate signs, so an application that pinned
	// the new certificate by hand has to have it before the activation.
	Overlap = 30 * 24 * time.Hour
	// PrepareBefore is how long before the end of the active certificate the
	// next one is prepared by the maintenance task.
	PrepareBefore = 90 * 24 * time.Hour
	// WarnBefore is when the panel and the metric warn: 60 days.
	WarnBefore = 60 * 24 * time.Hour
	// DefaultPublishDays is how long a prepared key is published before it may
	// be activated.
	DefaultPublishDays = 14
	// MaxPublishDays is the longest wait that can be asked for.
	MaxPublishDays = 90
)

// The states of a key.
const (
	StatePrepared = "prepared"
	StateActive   = "active"
	StateRetired  = "retired"
)

var (
	// ErrCertExpired reports that the active certificate has ended. Nothing is
	// signed with it: an application rejects it anyway, and the log should name
	// the cause.
	ErrCertExpired = errors.New("samlidp: the SAML signing certificate of the tenant has expired")
	// ErrPrepared reports that a key is prepared already.
	ErrPrepared = errors.New("samlidp: a signing key is prepared already")
	// ErrNothingPrepared reports an activation without a prepared key.
	ErrNothingPrepared = errors.New("samlidp: no signing key is prepared")
	// ErrTooEarly reports an activation of a key that has not been published
	// for as long as it was prepared with.
	ErrTooEarly = errors.New("samlidp: the prepared key has not been published long enough")
)

// Key is a signing key as it can be shown: the private key is not part of it.
type Key struct {
	ID          string
	State       string
	Certificate []byte // DER
	NotAfter    time.Time
	PublishDays int
	CreatedAt   time.Time
	ActivatedAt time.Time
	RetiredAt   time.Time
	// ActivatableAt is when a prepared key may be activated.
	ActivatableAt time.Time
}

// Keys keeps the signing keys of the tenants.
type Keys struct {
	pool *pgxpool.Pool
	box  *encrypt.Box
	now  func() time.Time
}

// NewKeys returns a Keys that encrypts private keys with box.
func NewKeys(pool *pgxpool.Pool, box *encrypt.Box) *Keys {
	return &Keys{pool: pool, box: box, now: time.Now}
}

func use(tenant, id string) string { return "saml_signing_key/" + tenant + "/" + id }

func (k *Keys) check(tenant string) error {
	if tenant == "" || tenant == directory.SystemTenant {
		return directory.ErrNotFound
	}
	return nil
}

// generate makes a key and a self-signed certificate: RSA 2048, SHA-256,
// subject CN=Tugra SAML <tenant>.
func (k *Keys) generate(tenant, state string, publishDays int) (generated, error) {
	priv, err := rsa.GenerateKey(rand.Reader, saml.MinRSABits)
	if err != nil {
		return generated{}, err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 127))
	if err != nil {
		return generated{}, err
	}
	now := k.now()
	tmpl := &x509.Certificate{
		SerialNumber: serial, Subject: pkix.Name{CommonName: "Tugra SAML " + tenant},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(CertLifetime), KeyUsage: x509.KeyUsageDigitalSignature,
		SignatureAlgorithm: x509.SHA256WithRSA,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		return generated{}, err
	}
	pkcs8, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return generated{}, err
	}
	return generated{pkcs8: pkcs8, params: dbgen.InsertSAMLSigningKeyParams{
		TenantID: tenant, State: state, Certificate: der,
		NotAfter: pgtype.Timestamptz{Time: tmpl.NotAfter, Valid: true}, PublishDays: int32(publishDays),
	}}, nil
}

// generated is a new key before it is stored.
type generated struct {
	pkcs8  []byte
	params dbgen.InsertSAMLSigningKeyParams
}

// store writes the key and seals the private key with the id that the row got.
func (k *Keys) store(ctx context.Context, q *dbgen.Queries, g generated) (pgtype.UUID, error) {
	id, err := q.InsertSAMLSigningKey(ctx, g.params)
	if err != nil {
		return pgtype.UUID{}, err
	}
	n, err := q.SealSAMLSigningKey(ctx, dbgen.SealSAMLSigningKeyParams{
		TenantID: g.params.TenantID, ID: id, PrivateKey: k.box.Seal(g.pkcs8, use(g.params.TenantID, directory.UUIDString(id))),
	})
	if err == nil && n != 1 {
		err = errors.New("samlidp: the new key was not sealed")
	}
	return id, err
}

// WithClock replaces the clock, for tests.
func (k *Keys) WithClock(now func() time.Time) *Keys {
	k.now = now
	return k
}

// Ensure makes the first signing key of the tenant if it has none. Replicas that
// race wait for each other on a lock, so one key results. It is called when the
// first SAML client is registered, and again before a key is read.
func (k *Keys) Ensure(ctx context.Context, tenant string) error {
	if err := k.check(tenant); err != nil {
		return err
	}
	return pgx.BeginFunc(ctx, k.pool, func(tx pgx.Tx) error {
		q := dbgen.New(tx)
		if err := q.LockSAMLSigningKeys(ctx, tenant); err != nil {
			return err
		}
		rows, err := q.SAMLSigningKeys(ctx, tenant)
		if err != nil {
			return err
		}
		for _, r := range rows {
			if r.State == StateActive {
				return nil
			}
		}
		g, err := k.generate(tenant, StateActive, DefaultPublishDays)
		if err != nil {
			return err
		}
		_, err = k.store(ctx, q, g)
		return err
	})
}

func keyOf(id pgtype.UUID, state string, cert []byte, notAfter pgtype.Timestamptz, days int32, created, activated, retired pgtype.Timestamptz) Key {
	out := Key{ID: directory.UUIDString(id), State: state, Certificate: cert, NotAfter: notAfter.Time, PublishDays: int(days), CreatedAt: created.Time}
	if activated.Valid {
		out.ActivatedAt = activated.Time
	}
	if retired.Valid {
		out.RetiredAt = retired.Time
	}
	if state == StatePrepared {
		out.ActivatableAt = created.Time.Add(time.Duration(days) * 24 * time.Hour)
	}
	return out
}

// List returns the keys of the tenant that are not deleted: the active one, the
// prepared one and the retired ones within the overlap.
func (k *Keys) List(ctx context.Context, tenant string) ([]Key, error) {
	if err := k.check(tenant); err != nil {
		return nil, err
	}
	rows, err := dbgen.New(k.pool).SAMLSigningKeys(ctx, tenant)
	if err != nil {
		return nil, err
	}
	out := make([]Key, 0, len(rows))
	for _, r := range rows {
		out = append(out, keyOf(r.ID, r.State, r.Certificate, r.NotAfter, r.PublishDays, r.CreatedAt, r.ActivatedAt, r.RetiredAt))
	}
	return out, nil
}

// Published returns the keys that the metadata lists: the active one first, then
// the prepared one, then the retired ones within the overlap.
func (k *Keys) Published(ctx context.Context, tenant string) ([]Key, error) {
	if err := k.check(tenant); err != nil {
		return nil, err
	}
	rows, err := dbgen.New(k.pool).SAMLPublishedKeys(ctx, dbgen.SAMLPublishedKeysParams{TenantID: tenant, OverlapSeconds: Overlap.Seconds()})
	if err != nil {
		return nil, err
	}
	out := make([]Key, 0, len(rows))
	for _, r := range rows {
		out = append(out, keyOf(r.ID, r.State, r.Certificate, r.NotAfter, 0, r.CreatedAt, r.ActivatedAt, r.RetiredAt))
	}
	return out, nil
}

// Prepare makes the next key, which the metadata publishes at once and which
// signs nothing until Activate. publishDays (1 to 90, 14 if 0) is how long it
// has to be published before it may be activated. It returns ErrPrepared if one
// is prepared already.
func (k *Keys) Prepare(ctx context.Context, tenant string, publishDays int) (Key, error) {
	if err := k.check(tenant); err != nil {
		return Key{}, err
	}
	if publishDays == 0 {
		publishDays = DefaultPublishDays
	}
	if publishDays < 1 || publishDays > MaxPublishDays {
		return Key{}, fmt.Errorf("%w: publish_days is 1 to %d", directory.ErrInvalid, MaxPublishDays)
	}
	var out Key
	err := pgx.BeginFunc(ctx, k.pool, func(tx pgx.Tx) error {
		q := dbgen.New(tx)
		if err := q.LockSAMLSigningKeys(ctx, tenant); err != nil {
			return err
		}
		rows, err := q.SAMLSigningKeys(ctx, tenant)
		if err != nil {
			return err
		}
		active := false
		for _, r := range rows {
			switch r.State {
			case StatePrepared:
				return ErrPrepared
			case StateActive:
				active = true
			}
		}
		if !active {
			return directory.ErrNotFound // the tenant has no SAML client yet
		}
		g, err := k.generate(tenant, StatePrepared, publishDays)
		if err != nil {
			return err
		}
		id, err := k.store(ctx, q, g)
		if err != nil {
			return err
		}
		p := g.params
		out = keyOf(id, p.State, p.Certificate, p.NotAfter, p.PublishDays, pgtype.Timestamptz{Time: k.now(), Valid: true}, pgtype.Timestamptz{}, pgtype.Timestamptz{})
		return nil
	})
	return out, err
}

// DropPrepared deletes the prepared key, which has not signed anything.
func (k *Keys) DropPrepared(ctx context.Context, tenant string) error {
	if err := k.check(tenant); err != nil {
		return err
	}
	return pgx.BeginFunc(ctx, k.pool, func(tx pgx.Tx) error {
		q := dbgen.New(tx)
		if err := q.LockSAMLSigningKeys(ctx, tenant); err != nil {
			return err
		}
		n, err := q.DeleteSAMLPreparedKey(ctx, tenant)
		if err == nil && n == 0 {
			return ErrNothingPrepared
		}
		return err
	})
}

// Activate makes the prepared key the one that signs, and retires the active
// one, which stays in the metadata for the overlap. It refuses until the
// prepared key has been published for the days it was prepared with: an
// application that pinned the certificate by hand needs that time, and the
// overlap does not help it because one certificate signs.
func (k *Keys) Activate(ctx context.Context, tenant string) error {
	if err := k.check(tenant); err != nil {
		return err
	}
	return pgx.BeginFunc(ctx, k.pool, func(tx pgx.Tx) error {
		q := dbgen.New(tx)
		if err := q.LockSAMLSigningKeys(ctx, tenant); err != nil {
			return err
		}
		rows, err := q.SAMLSigningKeys(ctx, tenant)
		if err != nil {
			return err
		}
		var prepared *dbgen.SAMLSigningKeysRow
		for i := range rows {
			if rows[i].State == StatePrepared {
				prepared = &rows[i]
			}
		}
		if prepared == nil {
			return ErrNothingPrepared
		}
		if prepared.DbNow.Time.Before(prepared.CreatedAt.Time.Add(time.Duration(prepared.PublishDays) * 24 * time.Hour)) {
			return ErrTooEarly
		}
		if _, err := q.RetireSAMLSigningKey(ctx, tenant); err != nil {
			return err
		}
		n, err := q.ActivateSAMLSigningKey(ctx, dbgen.ActivateSAMLSigningKeyParams{TenantID: tenant, ID: prepared.ID})
		if err == nil && n == 0 {
			return ErrTooEarly
		}
		return err
	})
}

// Signer returns the key that signs for the tenant and its certificate. It makes
// the first key if there is none. An expired certificate is ErrCertExpired.
func (k *Keys) Signer(ctx context.Context, tenant string) (crypto.Signer, *x509.Certificate, error) {
	if err := k.Ensure(ctx, tenant); err != nil {
		return nil, nil, err
	}
	rows, err := dbgen.New(k.pool).SAMLSigningKeys(ctx, tenant)
	if err != nil {
		return nil, nil, err
	}
	for _, r := range rows {
		if r.State != StateActive {
			continue
		}
		cert, err := x509.ParseCertificate(r.Certificate)
		if err != nil {
			return nil, nil, err
		}
		if saml.WeakKey(cert) {
			return nil, nil, fmt.Errorf("SAML signing key of %s: %w", tenant, saml.ErrWeakKey)
		}
		if !k.now().Before(cert.NotAfter) {
			return nil, nil, ErrCertExpired
		}
		raw, err := k.box.Open(r.PrivateKey, use(tenant, directory.UUIDString(r.ID)))
		if err != nil {
			return nil, nil, fmt.Errorf("SAML signing key of %s: %w", tenant, err)
		}
		parsed, err := x509.ParsePKCS8PrivateKey(raw)
		if err != nil {
			return nil, nil, fmt.Errorf("SAML signing key of %s: %w", tenant, err)
		}
		signer, ok := parsed.(crypto.Signer)
		if !ok {
			return nil, nil, fmt.Errorf("SAML signing key of %s: not a signing key", tenant)
		}
		return signer, cert, nil
	}
	return nil, nil, directory.ErrNotFound
}

// PrepareExpiring prepares the next key for every tenant whose active
// certificate ends within PrepareBefore and that has none prepared. It is a
// maintenance task.
func (k *Keys) PrepareExpiring(ctx context.Context) error {
	tenants, err := dbgen.New(k.pool).SAMLKeysNeedingPreparation(ctx, PrepareBefore.Seconds())
	if err != nil {
		return err
	}
	var failed []error
	for _, t := range tenants {
		if _, err := k.Prepare(ctx, t, DefaultPublishDays); err != nil && !errors.Is(err, ErrPrepared) {
			failed = append(failed, fmt.Errorf("prepare the SAML signing key of %s: %w", t, err))
		}
	}
	return errors.Join(failed...)
}

// Purge deletes the retired keys that are older than the overlap.
func (k *Keys) Purge(ctx context.Context) error {
	_, err := dbgen.New(k.pool).PurgeSAMLSigningKeys(ctx, Overlap.Seconds())
	return err
}

// SecondsToExpiry is the time until the earliest end of an active certificate in
// any tenant, negative if one has ended. ok is false without any key.
func (k *Keys) SecondsToExpiry(ctx context.Context) (seconds float64, ok bool, err error) {
	v, err := dbgen.New(k.pool).SAMLActiveKeyEnd(ctx)
	if errors.Is(err, pgx.ErrNoRows) {
		return 0, false, nil
	}
	return v, err == nil, err
}

// Reencrypt moves the private keys that are under another encryption key to the
// current one.
func (k *Keys) Reencrypt(ctx context.Context) (int, error) {
	q := dbgen.New(k.pool)
	rows, err := q.SAMLKeysToReencrypt(ctx, k.box.CurrentPrefix())
	if err != nil {
		return 0, err
	}
	moved := 0
	var failed []error
	for _, r := range rows {
		plain, err := k.box.Open(r.PrivateKey, use(r.TenantID, directory.UUIDString(r.ID)))
		if err != nil {
			failed = append(failed, fmt.Errorf("SAML signing key of %s: %w", r.TenantID, err))
			continue
		}
		n, err := q.ReencryptSAMLKey(ctx, dbgen.ReencryptSAMLKeyParams{
			TenantID: r.TenantID, ID: r.ID, Previous: r.PrivateKey, PrivateKey: k.box.Seal(plain, use(r.TenantID, directory.UUIDString(r.ID))),
		})
		if err != nil {
			return moved, err
		}
		moved += int(n)
	}
	return moved, errors.Join(failed...)
}

// Pending counts the private keys that are not under the current key.
func (k *Keys) Pending(ctx context.Context) (int64, error) {
	return dbgen.New(k.pool).CountSAMLKeysToReencrypt(ctx, k.box.CurrentPrefix())
}

// Name says what is kept encrypted, for messages.
func (k *Keys) Name() string { return "SAML signing keys" }

// Unreadable counts the private keys that no configured key can read.
func (k *Keys) Unreadable(ctx context.Context) (int64, error) {
	return dbgen.New(k.pool).CountSAMLKeysUnderUnknownKey(ctx, k.box.Prefixes())
}
