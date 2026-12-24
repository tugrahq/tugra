// Package onetime issues and consumes single-use tokens for flows such as email
// verification, password reset and invitations. A token is random, only its hash
// is stored, and it can be consumed once. The PostgreSQL table is shared by all
// replicas, so once holds across them.
package onetime

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/tugrahq/tugra/internal/db/dbgen"
)

// tokenBytes is the size of the random value: 256 bits.
const tokenBytes = 32

// ErrInvalid is returned for a token that is unknown, expired, already used, of
// another purpose or of another tenant. The cases are not told apart, so a
// caller cannot learn which tokens exist.
var ErrInvalid = errors.New("the token is invalid, expired or used")

// Store keeps the tokens.
type Store struct {
	pool *pgxpool.Pool
}

// New returns a Store on pool.
func New(pool *pgxpool.Pool) *Store {
	return &Store{pool: pool}
}

// Params describe a token to issue.
type Params struct {
	Tenant string
	// Purpose names the flow, for example "password_reset". A token can be
	// consumed only for the purpose it was issued for.
	Purpose string
	// Subject is the id of what the token is about, such as a user id.
	Subject string
	// TTL is how long the token can be used. It must be positive.
	TTL time.Duration
	// Data is optional and bound to the token. It is stored as it is, so it
	// must not hold a secret.
	Data []byte
	// Replace invalidates the older tokens of the same purpose and subject,
	// so that only the newest one works.
	Replace bool
}

// Issue creates a token and returns its value. The value is not stored and
// cannot be read back, so it is shown to its receiver only once.
func (s *Store) Issue(ctx context.Context, p Params) (string, error) {
	if p.Tenant == "" || p.Purpose == "" || p.Subject == "" || p.TTL <= 0 {
		return "", errors.New("onetime: tenant, purpose, subject and a positive ttl are required")
	}
	token := newToken()
	err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		q := dbgen.New(tx)
		if p.Replace {
			if err := q.LockOneTimeTokenSubject(ctx, dbgen.LockOneTimeTokenSubjectParams{TenantID: p.Tenant, Subject: p.Subject, Purpose: p.Purpose}); err != nil {
				return err
			}
			if _, err := q.DeleteSubjectOneTimeTokens(ctx, dbgen.DeleteSubjectOneTimeTokensParams{TenantID: p.Tenant, Subject: p.Subject, Purposes: []string{p.Purpose}}); err != nil {
				return err
			}
		}
		return q.AddOneTimeToken(ctx, dbgen.AddOneTimeTokenParams{
			TenantID: p.Tenant, Hash: hash(token), Purpose: p.Purpose, Subject: p.Subject, Data: p.Data, TtlSeconds: p.TTL.Seconds(),
		})
	})
	if err != nil {
		return "", fmt.Errorf("onetime: issue: %w", err)
	}
	return token, nil
}

// Consumed is what a token was issued for.
type Consumed struct {
	Subject string
	Data    []byte
}

// Consume uses the token up. Of any number of calls with the same token, also
// at the same moment and on different replicas, one succeeds and the others
// return ErrInvalid.
func (s *Store) Consume(ctx context.Context, tenant, purpose, token string) (Consumed, error) {
	return Consume(ctx, dbgen.New(s.pool), tenant, purpose, token)
}

// Consume is Store.Consume inside a transaction of the caller, so that the token
// stays unused if what it is for cannot be written.
func Consume(ctx context.Context, q *dbgen.Queries, tenant, purpose, token string) (Consumed, error) {
	h, ok := parse(token)
	if !ok {
		return Consumed{}, ErrInvalid
	}
	row, err := q.ConsumeOneTimeToken(ctx, dbgen.ConsumeOneTimeTokenParams{TenantID: tenant, Hash: h, Purpose: purpose})
	if errors.Is(err, pgx.ErrNoRows) {
		return Consumed{}, ErrInvalid
	}
	if err != nil {
		return Consumed{}, fmt.Errorf("onetime: consume: %w", err)
	}
	return Consumed{Subject: row.Subject, Data: row.Data}, nil
}

// Pending is a token that has not been used yet.
type Pending struct {
	Consumed
	// Issued is when the token was made, and Now the time of the read, both by
	// the clock of the database.
	Issued, Now time.Time
}

// Peek returns what a token was issued for without using it up, so that a
// caller can refuse a request before it burns the token. It returns ErrInvalid
// where Consume would.
func (s *Store) Peek(ctx context.Context, tenant, purpose, token string) (Pending, error) {
	h, ok := parse(token)
	if !ok {
		return Pending{}, ErrInvalid
	}
	row, err := dbgen.New(s.pool).GetOneTimeToken(ctx, dbgen.GetOneTimeTokenParams{TenantID: tenant, Hash: h, Purpose: purpose})
	if errors.Is(err, pgx.ErrNoRows) {
		return Pending{}, ErrInvalid
	}
	if err != nil {
		return Pending{}, fmt.Errorf("onetime: peek: %w", err)
	}
	return Pending{Consumed: Consumed{Subject: row.Subject, Data: row.Data}, Issued: row.CreatedAt.Time, Now: row.Now.Time}, nil
}

// Invalidate deletes the unused tokens of a subject, for the given purposes or,
// without any, for all of them. Use it when what the tokens were issued for
// changes, such as the email address of a user.
func (s *Store) Invalidate(ctx context.Context, tenant, subject string, purposes ...string) error {
	return Invalidate(ctx, dbgen.New(s.pool), tenant, subject, purposes...)
}

// Invalidate is Store.Invalidate inside a transaction of the caller.
func Invalidate(ctx context.Context, q *dbgen.Queries, tenant, subject string, purposes ...string) error {
	if purposes == nil {
		purposes = []string{}
	}
	if _, err := q.DeleteSubjectOneTimeTokens(ctx, dbgen.DeleteSubjectOneTimeTokensParams{TenantID: tenant, Subject: subject, Purposes: purposes}); err != nil {
		return fmt.Errorf("onetime: invalidate: %w", err)
	}
	return nil
}

// Seen records that value was used, until ttl has passed, and says whether this
// is the first time. Only a hash of value is stored. Of any number of calls with
// the same value, also at the same moment and on different replicas, one gets
// true. It is for things that arrive from outside and have no one-time token of
// their own, such as the ID token of a native app: they are kept only until
// they would be refused anyway. The value is not a token that Issue made, and
// purpose keeps it apart from them.
func (s *Store) Seen(ctx context.Context, tenant, purpose, value string, ttl time.Duration) (first bool, err error) {
	if tenant == "" || purpose == "" || value == "" || ttl <= 0 {
		return false, errors.New("onetime: tenant, purpose, a value and a positive ttl are required")
	}
	sum := sha256.Sum256([]byte(purpose + "\x00" + value))
	err = dbgen.New(s.pool).AddOneTimeToken(ctx, dbgen.AddOneTimeTokenParams{
		TenantID: tenant, Hash: sum[:], Purpose: purpose, Subject: "seen", TtlSeconds: ttl.Seconds(),
	})
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) && pgErr.Code == "23505" { // unique_violation: seen before
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("onetime: seen: %w", err)
	}
	return true, nil
}

// Forget takes back a Seen: the value is new again. It is for the work that
// failed after Seen said it was the first, when the sender will try again. It
// says whether there was something to forget.
func (s *Store) Forget(ctx context.Context, tenant, purpose, value string) (bool, error) {
	sum := sha256.Sum256([]byte(purpose + "\x00" + value))
	n, err := dbgen.New(s.pool).DeleteOneTimeToken(ctx, dbgen.DeleteOneTimeTokenParams{TenantID: tenant, Hash: sum[:], Purpose: purpose})
	if err != nil {
		return false, fmt.Errorf("onetime: forget: %w", err)
	}
	return n > 0, nil
}

// Purge deletes tokens that are expired or used.
func Purge(ctx context.Context, pool *pgxpool.Pool) error {
	_, err := dbgen.New(pool).PurgeOneTimeTokens(ctx)
	return err
}

// newToken returns a random token. It is long and random, so a plain SHA-256
// hash is enough to store.
func newToken() string {
	b := make([]byte, tokenBytes)
	_, _ = rand.Read(b) // never fails since Go 1.24
	return base64.RawURLEncoding.EncodeToString(b)
}

// WellFormed reports whether token has the form of an issued token. It says
// nothing about whether it works.
func WellFormed(token string) bool {
	_, ok := parse(token)
	return ok
}

// parse returns the hash of a token of the form that newToken makes, and false
// for anything else, so that garbage never reaches the database.
func parse(token string) ([]byte, bool) {
	if len(token) != base64.RawURLEncoding.EncodedLen(tokenBytes) {
		return nil, false
	}
	raw, err := base64.RawURLEncoding.Strict().DecodeString(token)
	if err != nil || len(raw) != tokenBytes {
		return nil, false
	}
	return hash(token), true
}

func hash(token string) []byte {
	sum := sha256.Sum256([]byte(token))
	return sum[:]
}
