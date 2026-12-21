package oauth

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/tugrahq/tugra/internal/db/dbgen"
)

const (
	// CodeTTL is how long an application has to exchange a code. A code is used
	// right after the redirect, so a minute is plenty.
	CodeTTL = time.Minute

	codeBytes = 32
	// codeRetention is how long after expiry a used code is kept to find its reuse.
	codeRetention = 24 * time.Hour
)

var (
	// ErrInvalidCode is returned for a code that is unknown, expired, of another
	// tenant or of a client that is gone. The cases are not told apart.
	ErrInvalidCode = errors.New("the authorization code is invalid or expired")
	// ErrCodeReused is returned for a code that was used before. Redeem returns it
	// as a *ReuseError, which says what the first use started.
	ErrCodeReused = errors.New("the authorization code was already used")
)

// Code is what an authorization code stands for. The token endpoint checks the
// request against it: client, redirect URI and PKCE verifier have to match.
type Code struct {
	ClientID    string
	UserID      pgtype.UUID
	RedirectURI string
	Scopes      []string
	// Nonce is the nonce of the authorization request, empty if there was none.
	Nonce string
	// CodeChallenge is the S256 challenge, empty if the request had none. A
	// client that sent one has to send the verifier.
	CodeChallenge string
	// SSOSessionID is the single sign-on session of the sign-in. The client
	// session starts from it.
	SSOSessionID pgtype.UUID
	// AuthTime is when the user signed in, for the auth_time of the ID token.
	AuthTime time.Time
	// SessionID is the client session that the use of the code started. It is set
	// only in the Code of a *ReuseError, and is invalid if the first use started
	// none (it failed, or has not got so far).
	SessionID pgtype.UUID
}

// ReuseError says that a code was used a second time. Code is what the first
// use got: the client session that it started is to be ended.
type ReuseError struct{ Code Code }

func (*ReuseError) Error() string { return ErrCodeReused.Error() }

// Is makes errors.Is(err, ErrCodeReused) true.
func (*ReuseError) Is(target error) bool { return target == ErrCodeReused }

// Codes keeps the authorization codes of every tenant.
type Codes struct {
	pool *pgxpool.Pool
}

// NewCodes returns Codes on pool.
func NewCodes(pool *pgxpool.Pool) *Codes { return &Codes{pool: pool} }

// Issue stores a code for CodeTTL and returns its value, which is random and
// 256 bits long. Only its hash is stored, so the value cannot be read back.
func (c *Codes) Issue(ctx context.Context, tenant string, code Code) (string, error) {
	if tenant == "" || code.ClientID == "" || !code.UserID.Valid || !code.SSOSessionID.Valid || code.RedirectURI == "" || len(code.Scopes) == 0 || code.AuthTime.IsZero() {
		return "", errors.New("oauth: a code needs a tenant, client, user, session, redirect URI, scope and auth time")
	}
	value := newCode()
	err := dbgen.New(c.pool).AddAuthorizationCode(ctx, dbgen.AddAuthorizationCodeParams{
		TenantID: tenant, Hash: hashCode(value), ClientID: code.ClientID, UserID: code.UserID, SsoSessionID: code.SSOSessionID,
		RedirectUri: code.RedirectURI, Scopes: code.Scopes, Nonce: code.Nonce, CodeChallenge: code.CodeChallenge,
		AuthTime: pgtype.Timestamptz{Time: code.AuthTime, Valid: true}, TtlSeconds: CodeTTL.Seconds(),
	})
	if err != nil {
		return "", fmt.Errorf("oauth: store the code: %w", err)
	}
	return value, nil
}

// Redeem uses the code up. Of any number of calls with the same code, also at
// the same moment and on different replicas, one succeeds. The others get
// ErrInvalidCode, or a *ReuseError if the code was used before.
func (c *Codes) Redeem(ctx context.Context, tenant, value string) (Code, error) {
	h, ok := parseCode(value)
	if !ok {
		return Code{}, ErrInvalidCode
	}
	q := dbgen.New(c.pool)
	row, err := q.ConsumeAuthorizationCode(ctx, dbgen.ConsumeAuthorizationCodeParams{TenantID: tenant, Hash: h})
	if err == nil {
		return Code{
			ClientID: row.ClientID, UserID: row.UserID, SSOSessionID: row.SsoSessionID, RedirectURI: row.RedirectUri,
			Scopes: row.Scopes, Nonce: row.Nonce, CodeChallenge: row.CodeChallenge, AuthTime: row.AuthTime.Time,
		}, nil
	}
	if !errors.Is(err, pgx.ErrNoRows) {
		return Code{}, fmt.Errorf("oauth: use the code: %w", err)
	}
	used, err := q.MarkAuthorizationCodeReused(ctx, dbgen.MarkAuthorizationCodeReusedParams{TenantID: tenant, Hash: h})
	if errors.Is(err, pgx.ErrNoRows) {
		return Code{}, ErrInvalidCode
	}
	if err != nil {
		return Code{}, fmt.Errorf("oauth: mark the reused code: %w", err)
	}
	return Code{}, &ReuseError{Code: Code{
		ClientID: used.ClientID, UserID: used.UserID, SSOSessionID: used.SsoSessionID, RedirectURI: used.RedirectUri,
		Scopes: used.Scopes, Nonce: used.Nonce, CodeChallenge: used.CodeChallenge, AuthTime: used.AuthTime.Time, SessionID: used.SessionID,
	}}
}

// Link records the client session that the use of a code started, so that a
// second use of the code can end it. The code has to be used already. It returns
// ErrCodeReused if the second use came first: the session is recorded, and the
// caller has to end it.
func (c *Codes) Link(ctx context.Context, tenant, value string, sessionID pgtype.UUID) error {
	h, ok := parseCode(value)
	if !ok || !sessionID.Valid {
		return ErrInvalidCode
	}
	reused, err := dbgen.New(c.pool).LinkAuthorizationCode(ctx, dbgen.LinkAuthorizationCodeParams{TenantID: tenant, Hash: h, SessionID: sessionID})
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrInvalidCode
	}
	if err != nil {
		return fmt.Errorf("oauth: link the code: %w", err)
	}
	if reused {
		return ErrCodeReused
	}
	return nil
}

// PurgeCodes deletes the codes that expired. A code that was used stays for a
// day, so that its reuse is found.
func PurgeCodes(ctx context.Context, pool *pgxpool.Pool) error {
	if _, err := dbgen.New(pool).PurgeAuthorizationCodes(ctx, codeRetention.Seconds()); err != nil {
		return fmt.Errorf("oauth: purge the codes: %w", err)
	}
	return nil
}

// newCode returns a random code. It is long and random, so a plain SHA-256 hash
// is enough to store.
func newCode() string {
	b := make([]byte, codeBytes)
	_, _ = rand.Read(b) // never fails since Go 1.24
	return base64.RawURLEncoding.EncodeToString(b)
}

// parseCode returns the hash of a code of the form that newCode makes, and
// false for anything else, so that garbage never reaches the database.
func parseCode(value string) ([]byte, bool) {
	if len(value) != base64.RawURLEncoding.EncodedLen(codeBytes) {
		return nil, false
	}
	raw, err := base64.RawURLEncoding.Strict().DecodeString(value)
	if err != nil || len(raw) != codeBytes {
		return nil, false
	}
	return hashCode(value), true
}

func hashCode(value string) []byte {
	sum := sha256.Sum256([]byte(value))
	return sum[:]
}
