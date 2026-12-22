// Package enrolcode keeps the one-time codes that prove a second thing besides
// the password when a user sets up the first second factor under the required
// policy. A code is sent to the verified email address of the user or issued by
// an administrator. It is bound to the user and the tenant, works for 10
// minutes, is kept only as a keyed hash, and is discarded after five wrong
// tries.
//
// A right code does not set up anything by itself. It is proved for one
// sign-in (the binding), and that sign-in alone can then set up the factor, once.
package enrolcode

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/tugrahq/tugra/internal/db/dbgen"
	"github.com/tugrahq/tugra/internal/directory"
)

const (
	// TTL is how long a code works.
	TTL = 10 * time.Minute
	// ProofTTL is how long a sign-in that proved a code has to set up the app.
	ProofTTL = 15 * time.Minute
	// MaxFailures is how many wrong tries a code allows. The next one finds it
	// discarded.
	MaxFailures = 5
	// digits is the length of a code. Eight digits and five tries are a chance
	// of five in a hundred million.
	digits = 8
)

// The sources of a code.
const (
	// SourceEmail is a code that was sent to the address of the user.
	SourceEmail = "email"
	// SourceAdmin is a code that an administrator issued.
	SourceAdmin = "admin"
)

var (
	// ErrInvalid reports a code that is wrong, expired, used, discarded or of
	// another user. The cases are not told apart.
	ErrInvalid = errors.New("the enrolment code is invalid, expired or used")
	// ErrNoUser reports that the tenant has no active user with the id.
	ErrNoUser = errors.New("no such active user")
)

// Store keeps the codes. Callers decide who may issue one: it checks codes, not
// permissions.
type Store struct {
	pool *pgxpool.Pool
	key  []byte
}

// NewStore returns a Store. key makes the hashes of the codes; without it a
// copy of the table could be searched for the few millions of codes.
func NewStore(pool *pgxpool.Pool, key []byte) *Store {
	return &Store{pool: pool, key: key}
}

// Issue makes a new code for the active user, which replaces the one the user
// had, and returns it. It is the only time the code can be read.
func (s *Store) Issue(ctx context.Context, tenant string, user pgtype.UUID, source string) (string, error) {
	code := newCode()
	err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		q := dbgen.New(tx)
		state, err := q.LockUser(ctx, dbgen.LockUserParams{TenantID: tenant, ID: user})
		if errors.Is(err, pgx.ErrNoRows) || (err == nil && state != "active") {
			return ErrNoUser
		}
		if err != nil {
			return err
		}
		return q.PutEnrolmentCode(ctx, dbgen.PutEnrolmentCodeParams{
			TenantID: tenant, UserID: user, Source: source, CodeHash: s.hash("code", tenant, user, code), TtlSeconds: TTL.Seconds(),
		})
	})
	if err != nil {
		return "", err
	}
	return code, nil
}

// Prove checks the code of the user and, if it is right, proves it for the
// binding, a value that names the sign-in (its challenge, step or session). It
// returns the source of the code. A wrong code counts, and the fifth wrong one
// discards the code. The same binding may prove again; another cannot.
func (s *Store) Prove(ctx context.Context, tenant string, user pgtype.UUID, input, binding string) (string, error) {
	given, ok := normalise(input)
	if !ok {
		return "", ErrInvalid // not a guess
	}
	var source string
	var wrong bool
	err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		q := dbgen.New(tx)
		row, err := q.LockEnrolmentCode(ctx, dbgen.LockEnrolmentCodeParams{TenantID: tenant, UserID: user})
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrInvalid
		}
		if err != nil {
			return err
		}
		bound := s.hash("binding", tenant, user, binding)
		if row.ProvedFor != nil {
			if !hmac.Equal(row.ProvedFor, bound) {
				return ErrInvalid // used by another sign-in
			}
			source = row.Source
			return nil
		}
		if !hmac.Equal(row.CodeHash, s.hash("code", tenant, user, given)) {
			if row.Failures+1 >= MaxFailures {
				_, err = q.DeleteEnrolmentCode(ctx, dbgen.DeleteEnrolmentCodeParams{TenantID: tenant, UserID: user})
			} else {
				err = q.FailEnrolmentCode(ctx, dbgen.FailEnrolmentCodeParams{TenantID: tenant, UserID: user})
			}
			if err != nil {
				return err
			}
			wrong = true // the count is written, so the transaction ends without an error
			return nil
		}
		source = row.Source
		return q.ProveEnrolmentCode(ctx, dbgen.ProveEnrolmentCodeParams{TenantID: tenant, UserID: user, ProvedFor: bound, TtlSeconds: ProofTTL.Seconds()})
	})
	if err == nil && wrong {
		return "", ErrInvalid
	}
	return source, err
}

// Proved reports whether a code was proved for the binding and is still good.
func (s *Store) Proved(ctx context.Context, tenant string, user pgtype.UUID, binding string) (bool, error) {
	n, err := dbgen.New(s.pool).EnrolmentCodeProved(ctx, dbgen.EnrolmentCodeProvedParams{
		TenantID: tenant, UserID: user, ProvedFor: s.hash("binding", tenant, user, binding),
	})
	return n > 0, err
}

// Forget deletes the code of the user, used or not.
func (s *Store) Forget(ctx context.Context, tenant string, user pgtype.UUID) error {
	_, err := dbgen.New(s.pool).DeleteEnrolmentCode(ctx, dbgen.DeleteEnrolmentCodeParams{TenantID: tenant, UserID: user})
	return err
}

// Purge deletes the codes that expired.
func (s *Store) Purge(ctx context.Context) error {
	_, err := dbgen.New(s.pool).PurgeEnrolmentCodes(ctx)
	return err
}

// hash is a keyed hash of a value, bound to the tenant and the user, and to what
// the value is for.
func (s *Store) hash(what, tenant string, user pgtype.UUID, value string) []byte {
	mac := hmac.New(sha256.New, s.key)
	for _, part := range []string{what, tenant, directory.UUIDString(user), value} {
		mac.Write([]byte(part))
		mac.Write([]byte{0})
	}
	return mac.Sum(nil)
}

// newCode returns a random code of digits digits.
func newCode() string {
	out := make([]byte, digits)
	for i := range out {
		// Rejection sampling keeps every digit equally likely.
		for {
			var b [1]byte
			_, _ = rand.Read(b[:]) // never fails since Go 1.24
			if b[0] < 250 {
				out[i] = '0' + b[0]%10
				break
			}
		}
	}
	return string(out)
}

// Format writes a code in two groups, which is easier to read and to type.
func Format(code string) string {
	if len(code) != digits {
		return code
	}
	return code[:digits/2] + " " + code[digits/2:]
}

// normalise returns the digits of a code as a user types it: groups may be
// separated by spaces or hyphens.
func normalise(input string) (string, bool) {
	if len(input) > 32 {
		return "", false
	}
	s := strings.NewReplacer(" ", "", "-", "").Replace(input)
	if len(s) != digits || strings.Trim(s, "0123456789") != "" {
		return "", false
	}
	return s, true
}
