// Package totp keeps the second factor of the users: one time-based one-time
// password factor (RFC 6238) each. A factor counts only after it is confirmed
// with a first code. A code works once, and wrong codes are limited per user.
//
// The secret leaves this package only in the answer to Enroll. It is stored
// encrypted and never appears in errors or logs.
package totp

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1" // #nosec G505 -- HMAC-SHA-1 is what authenticator apps use (RFC 6238)
	"encoding/base32"
	"encoding/binary"
	"errors"
	"fmt"
	"log/slog"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/tugrahq/tugra/internal/audit"
	"github.com/tugrahq/tugra/internal/db/dbgen"
	"github.com/tugrahq/tugra/internal/directory"
	"github.com/tugrahq/tugra/internal/encrypt"
	"github.com/tugrahq/tugra/internal/logsafe"
	"github.com/tugrahq/tugra/internal/ratelimit"
)

const (
	// The values every authenticator app supports.
	digits = 6
	period = 30 * time.Second
	// skew is how many steps the clock of the app may be off, each way.
	skew = 1
	// secretSize is 160 bits, the size RFC 4226 recommends.
	secretSize = 20
	// pendingTTL is how long an unconfirmed enrolment is kept.
	pendingTTL = 24 * time.Hour
	// maxInput is the longest code that is looked at.
	maxInput = 16
)

var encoding = base32.StdEncoding.WithPadding(base32.NoPadding)

var (
	// ErrInvalidCode reports a code that is wrong, too old or already used.
	ErrInvalidCode = errors.New("invalid code")
	// ErrNoFactor reports that the user has no factor to check, confirm or
	// remove.
	ErrNoFactor = errors.New("no second factor")
	// ErrEnrolled reports that the user has a confirmed factor, which only
	// Remove ends.
	ErrEnrolled = errors.New("a second factor is already set up")
	// ErrNoUser reports that the tenant has no active user with the id.
	ErrNoUser = errors.New("no such active user")
)

// Enrolment is what the user needs to set up the authenticator app. It is
// secret: show it once and keep no copy.
type Enrolment struct {
	// Secret is the key in base32, for typing it by hand.
	Secret string
	// URI is the otpauth URI, for a QR code.
	URI string
}

// Store keeps the factors in the database, secrets encrypted. Callers have to
// decide who may call it: it checks codes, not permissions.
type Store struct {
	pool    *pgxpool.Pool
	box     *encrypt.Box
	limiter *ratelimit.Limiter
	logger  *slog.Logger
	now     func() time.Time
	// recorder writes the event of a recovery code that was used. It may be nil.
	recorder *audit.Recorder
}

// NewStore returns a Store that encrypts secrets with box and counts attempts
// with limiter.
func NewStore(pool *pgxpool.Pool, box *encrypt.Box, limiter *ratelimit.Limiter, logger *slog.Logger) *Store {
	return &Store{pool: pool, box: box, limiter: limiter, logger: logger, now: time.Now}
}

// WithClock makes the store read the time from now instead of the system
// clock, and returns the store. Tests use it to keep the codes they make and
// the codes the store accepts in the same time step: the system clock may cross
// a step between the two.
func (s *Store) WithClock(now func() time.Time) *Store {
	s.now = now
	return s
}

// Enroll makes a new secret for the user and returns it with the URI for the
// app, which shows issuer and account. It replaces an enrolment that was not
// confirmed. It returns ErrEnrolled if the user has a confirmed factor and
// ErrNoUser if the user is not active.
func (s *Store) Enroll(ctx context.Context, tenant string, user pgtype.UUID, issuer, account string) (Enrolment, error) {
	secret := make([]byte, secretSize)
	_, _ = rand.Read(secret) // never fails
	sealed := s.box.Seal(secret, use(tenant, user))
	err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		q := dbgen.New(tx)
		// The lock keeps a deletion of the user from leaving the factor behind.
		state, err := q.LockUser(ctx, dbgen.LockUserParams{TenantID: tenant, ID: user})
		if errors.Is(err, pgx.ErrNoRows) || (err == nil && state != "active") {
			return ErrNoUser
		}
		if err != nil {
			return err
		}
		n, err := q.StartTOTPEnrolment(ctx, dbgen.StartTOTPEnrolmentParams{TenantID: tenant, UserID: user, Secret: sealed})
		if err == nil && n == 0 {
			err = ErrEnrolled
		}
		return err
	})
	if err != nil {
		return Enrolment{}, err
	}
	encoded := encoding.EncodeToString(secret)
	return Enrolment{Secret: encoded, URI: uri(encoded, issuer, account)}, nil
}

// Confirm turns the enrolment of the user into a factor, with a code of the new
// secret. It returns ErrNoFactor without an enrolment, ErrEnrolled if the
// factor is confirmed already, ErrInvalidCode for a wrong code and a
// *ratelimit.LimitedError after too many wrong codes.
func (s *Store) Confirm(ctx context.Context, tenant string, user pgtype.UUID, input string) error {
	return s.check(ctx, tenant, user, input, false)
}

// Verify checks a second factor code against the factor of the user and uses
// it up: the code of the app, or a recovery code (see VerifyFactor). It returns
// ErrNoFactor without a confirmed factor, ErrInvalidCode for a code that does
// not work and a *ratelimit.LimitedError after too many wrong codes. The limit
// is its own: a right password does not reset it.
func (s *Store) Verify(ctx context.Context, tenant string, user pgtype.UUID, input string) error {
	_, err := s.VerifyFactor(ctx, tenant, user, input)
	return err
}

func (s *Store) check(ctx context.Context, tenant string, user pgtype.UUID, input string, confirmed bool) error {
	q := dbgen.New(s.pool)
	factor, err := q.TOTPFactor(ctx, dbgen.TOTPFactorParams{TenantID: tenant, UserID: user})
	switch {
	case errors.Is(err, pgx.ErrNoRows), err == nil && confirmed && !factor.ConfirmedAt.Valid:
		return ErrNoFactor
	case err != nil:
		return err
	case !confirmed && factor.ConfirmedAt.Valid:
		return ErrEnrolled
	}
	given, ok := parseCode(input)
	if !ok {
		return ErrInvalidCode // not a guess, so it does not count
	}
	attempt, err := s.limiter.Allow(ctx, ratelimit.TOTP, tenant, ratelimit.Subjects{ID: directory.UUIDString(user)})
	if err != nil {
		return err
	}
	secret, err := s.box.Open(factor.Secret, use(tenant, user))
	if err != nil {
		return fmt.Errorf("a TOTP secret of %s: %w", tenant, err)
	}
	matched, ok := match(secret, given, s.now(), factor.LastUsedStep)
	if !ok {
		if confirmed {
			s.wrongCode(ctx, tenant, user)
		}
		return ErrInvalidCode
	}
	// One update decides who used the code: the step only moves forward. The
	// enrolment time says that the factor was not replaced meanwhile.
	var n int64
	if confirmed {
		n, err = q.UseTOTPStep(ctx, dbgen.UseTOTPStepParams{TenantID: tenant, UserID: user, Step: matched, CreatedAt: factor.CreatedAt})
	} else {
		n, err = q.ConfirmTOTPFactor(ctx, dbgen.ConfirmTOTPFactorParams{TenantID: tenant, UserID: user, Step: matched, CreatedAt: factor.CreatedAt})
	}
	if err != nil {
		return err
	}
	if n == 0 {
		return ErrInvalidCode
	}
	// The code is used up, so failing now would only cost the user a code.
	if err := attempt.Succeeded(ctx); err != nil {
		s.logger.Error("cannot reset the attempts", "tenant", logsafe.Clean(tenant), "error", err.Error())
	}
	return nil
}

// wrongCode counts a wrong code of a confirmed factor and writes the event
// user.mfa_wrong_codes when they repeat, from which the security notice to the
// user follows. It never fails: the answer to the code is the same.
func (s *Store) wrongCode(ctx context.Context, tenant string, user pgtype.UUID) {
	if s.recorder == nil {
		return
	}
	// A caller that hangs up does not stop the count.
	ctx = context.WithoutCancel(ctx)
	subject := directory.UUIDString(user)
	_, err := s.limiter.Allow(ctx, ratelimit.TOTPWarning, tenant, ratelimit.Subjects{ID: subject})
	var limited *ratelimit.LimitedError
	switch {
	case errors.As(err, &limited):
		if limited.Started {
			s.recorder.Record(ctx, audit.Event{
				Tenant: tenant, Action: "user.mfa_wrong_codes", Outcome: audit.Success,
				Actor: audit.Actor{Type: audit.User, ID: subject, Realm: tenant}, Target: audit.Target{Type: "user", ID: subject},
			})
		}
	case err != nil:
		s.logger.Error("cannot count a wrong code", "tenant", logsafe.Clean(tenant), "error", err.Error())
	}
}

// Confirmed reports whether the user has a second factor. An enrolment that was
// not confirmed is none.
func (s *Store) Confirmed(ctx context.Context, tenant string, user pgtype.UUID) (bool, error) {
	factor, err := dbgen.New(s.pool).TOTPFactor(ctx, dbgen.TOTPFactorParams{TenantID: tenant, UserID: user})
	if errors.Is(err, pgx.ErrNoRows) {
		return false, nil
	}
	return err == nil && factor.ConfirmedAt.Valid, err
}

// Remove deletes the factor or the enrolment of the user and forgets the wrong
// codes. It asks for no code: the caller has to check one, or be allowed to
// reset the user. It returns ErrNoFactor if there is nothing to remove.
func (s *Store) Remove(ctx context.Context, tenant string, user pgtype.UUID) error {
	err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		return deleteFactor(ctx, dbgen.New(tx), tenant, user)
	})
	if err != nil {
		return err
	}
	return s.limiter.ClearUser(ctx, ratelimit.TOTP, tenant, directory.UUIDString(user))
}

// deleteFactor deletes the factor of the user with its recovery codes, which
// exist only while the factor does. It returns ErrNoFactor if there was no factor.
func deleteFactor(ctx context.Context, q *dbgen.Queries, tenant string, user pgtype.UUID) error {
	if _, err := q.DeleteRecoveryCodes(ctx, dbgen.DeleteRecoveryCodesParams{TenantID: tenant, UserID: user}); err != nil {
		return err
	}
	n, err := q.DeleteTOTPFactor(ctx, dbgen.DeleteTOTPFactorParams{TenantID: tenant, UserID: user})
	if err == nil && n == 0 {
		err = ErrNoFactor
	}
	return err
}

// Reset removes every second factor of a user who lost the device, the factor
// of the authenticator app and the passkeys, and ends every session of the
// user, in one transaction. The caller has to be allowed to reset the user. It
// returns ErrNoFactor, and ends nothing, if there is nothing to remove, and
// ErrNoUser if the user does not exist. A passkey goes also if it is the only
// way of the user to sign in: a password reset gives a new one.
func (s *Store) Reset(ctx context.Context, tenant string, user pgtype.UUID) error {
	err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		q := dbgen.New(tx)
		if _, err := q.LockUser(ctx, dbgen.LockUserParams{TenantID: tenant, ID: user}); err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return ErrNoUser
			}
			return err
		}
		passkeys, err := q.CountPasskeys(ctx, dbgen.CountPasskeysParams{TenantID: tenant, UserID: user})
		if err != nil {
			return err
		}
		if err := deleteFactor(ctx, q, tenant, user); err != nil && (!errors.Is(err, ErrNoFactor) || passkeys == 0) {
			return err
		}
		if err := q.DeleteUserPasskeys(ctx, dbgen.DeleteUserPasskeysParams{TenantID: tenant, UserID: user}); err != nil {
			return err
		}
		return directory.EndSessions(ctx, q, tenant, user)
	})
	if err != nil {
		return err
	}
	// The reset is done, so failing now would only hide it from the audit log.
	if err := s.limiter.ClearUser(ctx, ratelimit.TOTP, tenant, directory.UUIDString(user)); err != nil {
		s.logger.Error("cannot reset the attempts", "tenant", logsafe.Clean(tenant), "error", err.Error())
	}
	return nil
}

// ConfirmedUsers returns those of the users who have a second factor, as
// Confirmed reports it for one.
func ConfirmedUsers(ctx context.Context, pool *pgxpool.Pool, tenant string, users []pgtype.UUID) (map[pgtype.UUID]bool, error) {
	found, err := dbgen.New(pool).ConfirmedTOTPUsers(ctx, dbgen.ConfirmedTOTPUsersParams{TenantID: tenant, UserIds: users})
	if err != nil {
		return nil, err
	}
	out := make(map[pgtype.UUID]bool, len(found))
	for _, id := range found {
		out[id] = true
	}
	return out, nil
}

// Purge deletes enrolments that nobody confirmed and the factors of deleted
// users, which a replica of the previous release leaves behind.
func (s *Store) Purge(ctx context.Context) error {
	q := dbgen.New(s.pool)
	if _, err := q.PurgeUnconfirmedTOTPFactors(ctx, pendingTTL.Seconds()); err != nil {
		return err
	}
	if _, err := q.PurgeDeletedUserTOTPFactors(ctx); err != nil {
		return err
	}
	_, err := q.PurgeOrphanRecoveryCodes(ctx)
	return err
}

// Reencrypt encrypts the secrets that are under another key with the current
// one, and returns how many it moved. It is safe on every replica at once. A
// secret it cannot read stays as it is and is in the error.
func (s *Store) Reencrypt(ctx context.Context) (int, error) {
	q := dbgen.New(s.pool)
	rows, err := q.TOTPSecretsToReencrypt(ctx, s.box.CurrentPrefix())
	if err != nil {
		return 0, err
	}
	moved := 0
	var failed []error
	for _, row := range rows {
		bound := use(row.TenantID, row.UserID)
		secret, err := s.box.Open(row.Secret, bound)
		if err != nil {
			failed = append(failed, fmt.Errorf("a TOTP secret of %s: %w", row.TenantID, err))
			continue
		}
		n, err := q.ReencryptTOTPSecret(ctx, dbgen.ReencryptTOTPSecretParams{
			TenantID: row.TenantID, UserID: row.UserID, Previous: row.Secret, Secret: s.box.Seal(secret, bound),
		})
		if err != nil {
			return moved, err
		}
		moved += int(n)
	}
	return moved, errors.Join(failed...)
}

// Pending counts the secrets that are not encrypted with the current key.
func (s *Store) Pending(ctx context.Context) (int64, error) {
	return dbgen.New(s.pool).CountTOTPSecretsToReencrypt(ctx, s.box.CurrentPrefix())
}

// Name says what the store keeps encrypted, for messages.
func (s *Store) Name() string { return "TOTP secrets" }

// Unreadable counts the secrets that no configured encryption key can read.
func (s *Store) Unreadable(ctx context.Context) (int64, error) {
	return dbgen.New(s.pool).CountTOTPSecretsUnderUnknownKey(ctx, s.box.Prefixes())
}

// use binds an encrypted secret to its row.
func use(tenant string, user pgtype.UUID) string {
	return "totp/" + tenant + "/" + directory.UUIDString(user)
}

// uri is the otpauth URI that authenticator apps read. The colon separates the
// issuer from the account in its label, so neither may hold one.
func uri(secret, issuer, account string) string {
	issuer = strings.ReplaceAll(issuer, ":", "")
	query := url.Values{
		"secret": {secret}, "issuer": {issuer}, "algorithm": {"SHA1"},
		"digits": {strconv.Itoa(digits)}, "period": {strconv.Itoa(int(period / time.Second))},
	}
	u := url.URL{
		Scheme: "otpauth", Host: "totp", Path: "/" + issuer + ":" + strings.ReplaceAll(account, ":", ""),
		// Some apps show a "+" as it is, so a space is written as %20.
		RawQuery: strings.ReplaceAll(query.Encode(), "+", "%20"),
	}
	return u.String()
}

// parseCode returns the digits of a code as a user types it. Apps show a space
// in the middle, so spaces are ignored.
func parseCode(input string) (string, bool) {
	if len(input) > maxInput {
		return "", false
	}
	s := strings.ReplaceAll(input, " ", "")
	if len(s) != digits || strings.Trim(s, "0123456789") != "" {
		return "", false
	}
	return s, true
}

// step is the number of the time step at t.
func step(t time.Time) int64 { return t.Unix() / int64(period/time.Second) }

// match returns the step whose code is given, among the steps around now that
// come after the last used one. It compares every step in the same time.
func match(secret []byte, given string, now time.Time, lastUsed int64) (int64, bool) {
	var found int64
	ok := false
	for s := step(now) - skew; s <= step(now)+skew; s++ {
		if hmac.Equal([]byte(code(secret, s, digits)), []byte(given)) && s > lastUsed && !ok {
			found, ok = s, true
		}
	}
	return found, ok
}

// code is the HOTP value (RFC 4226) of the time step, with length digits.
func code(secret []byte, step int64, length int) string {
	mac := hmac.New(sha1.New, secret)
	_ = binary.Write(mac, binary.BigEndian, step) // a hash does not fail
	sum := mac.Sum(nil)
	offset := sum[len(sum)-1] & 0x0f
	value := binary.BigEndian.Uint32(sum[offset:]) & 0x7fffffff
	modulo := uint32(1)
	for range length {
		modulo *= 10
	}
	return fmt.Sprintf("%0*d", length, value%modulo)
}
