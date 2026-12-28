package totp

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"strings"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"

	"github.com/tugrahq/tugra/internal/audit"
	"github.com/tugrahq/tugra/internal/db/dbgen"
	"github.com/tugrahq/tugra/internal/directory"
	"github.com/tugrahq/tugra/internal/logsafe"
	"github.com/tugrahq/tugra/internal/ratelimit"
)

// Recovery codes are the way back in after the device of the authenticator app
// is lost. A user gets RecoveryCodes of them when the factor is set up (and when
// they ask for new ones), each works once, and they exist only while the factor
// does.
//
// A code has 50 bits, which is too little to keep as a plain hash: someone who
// copied the table could search all of them offline. So a code is kept as an
// HMAC-SHA-256 under a key that comes from the encryption key, bound to the
// tenant and the user, like the enrolment codes. Without the key the table
// alone says nothing. Online guessing is limited by the same counter as the
// codes of the app, so a lockout holds for both kinds.
const (
	// RecoveryCodes is how many codes a user gets at a time.
	RecoveryCodes = 10
	// RecoveryLow is the number of codes left at or below which the account page
	// warns the user.
	RecoveryLow = 2

	recoveryLength = 10 // characters of a code, five bits each: 50 bits
	recoveryAlpha  = "abcdefghjklmnpqrstuvwxyz23456789"
	recoveryGroup  = recoveryLength / 2
)

// The kinds of second factor that VerifyFactor reports.
const (
	KindTOTP     = "totp"
	KindRecovery = "recovery"
)

// Used says which kind of code satisfied VerifyFactor.
type Used struct {
	// Kind is KindTOTP or KindRecovery.
	Kind string
	// RecoveryLeft is the number of recovery codes that remain after one was
	// used. It is only set for KindRecovery.
	RecoveryLeft int
}

// WithRecoveryAudit makes the store write the audit event of a recovery code
// that was used, wherever the code was typed, and returns the store. Without it
// no event is written.
func (s *Store) WithRecoveryAudit(r *audit.Recorder) *Store {
	s.recorder = r
	return s
}

// NewRecoveryCodes makes RecoveryCodes new codes for the user, which void the
// ones the user had, and returns them. It is the only time they can be read. It
// needs a confirmed factor: ErrNoFactor if there is none, ErrNoUser if the user
// is not active.
func (s *Store) NewRecoveryCodes(ctx context.Context, tenant string, user pgtype.UUID) ([]string, error) {
	codes := make([]string, RecoveryCodes)
	key := s.box.Derive("mfa-recovery-code")
	err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		q := dbgen.New(tx)
		// The lock keeps a removal of the factor from leaving codes behind.
		state, err := q.LockUser(ctx, dbgen.LockUserParams{TenantID: tenant, ID: user})
		if errors.Is(err, pgx.ErrNoRows) || (err == nil && state != "active") {
			return ErrNoUser
		}
		if err != nil {
			return err
		}
		factor, err := q.TOTPFactor(ctx, dbgen.TOTPFactorParams{TenantID: tenant, UserID: user})
		if errors.Is(err, pgx.ErrNoRows) || (err == nil && !factor.ConfirmedAt.Valid) {
			return ErrNoFactor
		}
		if err != nil {
			return err
		}
		if _, err := q.DeleteRecoveryCodes(ctx, dbgen.DeleteRecoveryCodesParams{TenantID: tenant, UserID: user}); err != nil {
			return err
		}
		for i := range codes {
			codes[i] = newRecoveryCode()
			if err := q.InsertRecoveryCode(ctx, dbgen.InsertRecoveryCodeParams{
				TenantID: tenant, UserID: user, CodeHash: recoveryHash(key, tenant, user, codes[i]),
			}); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	for i, c := range codes {
		codes[i] = FormatRecoveryCode(c)
	}
	return codes, nil
}

// RecoveryCodesLeft returns how many recovery codes the user has.
func (s *Store) RecoveryCodesLeft(ctx context.Context, tenant string, user pgtype.UUID) (int, error) {
	n, err := dbgen.New(s.pool).CountRecoveryCodes(ctx, dbgen.CountRecoveryCodesParams{TenantID: tenant, UserID: user})
	return int(n), err
}

// RecoveryCodesLeftOf returns how many codes each of the users has. A user
// without codes is not in the map.
func RecoveryCodesLeftOf(ctx context.Context, q *dbgen.Queries, tenant string, users []pgtype.UUID) (map[pgtype.UUID]int, error) {
	rows, err := q.CountRecoveryCodesOf(ctx, dbgen.CountRecoveryCodesOfParams{TenantID: tenant, UserIds: users})
	if err != nil {
		return nil, err
	}
	out := make(map[pgtype.UUID]int, len(rows))
	for _, row := range rows {
		out[row.UserID] = int(row.Codes)
	}
	return out, nil
}

// ResetRecoveryCodes deletes the recovery codes of the user and keeps the
// factor. The caller has to be allowed to do it. It returns ErrNoFactor if the
// user had no codes.
func (s *Store) ResetRecoveryCodes(ctx context.Context, tenant string, user pgtype.UUID) error {
	n, err := dbgen.New(s.pool).DeleteRecoveryCodes(ctx, dbgen.DeleteRecoveryCodesParams{TenantID: tenant, UserID: user})
	if err == nil && n == 0 {
		err = ErrNoFactor
	}
	return err
}

// VerifyFactor checks what a user typed as the second factor: the code of the
// app, or a recovery code. Which one it is, is told by its shape: six digits are
// a code of the app, ten characters in two groups a recovery code. It returns
// what Verify returns, and says which kind worked. A recovery code is used up.
// Both kinds count against the same limit.
func (s *Store) VerifyFactor(ctx context.Context, tenant string, user pgtype.UUID, input string) (Used, error) {
	if _, ok := parseCode(input); !ok {
		if code, ok := parseRecoveryCode(input); ok {
			return s.useRecoveryCode(ctx, tenant, user, code)
		}
	}
	return Used{Kind: KindTOTP}, s.check(ctx, tenant, user, input, true)
}

func (s *Store) useRecoveryCode(ctx context.Context, tenant string, user pgtype.UUID, code string) (Used, error) {
	q := dbgen.New(s.pool)
	factor, err := q.TOTPFactor(ctx, dbgen.TOTPFactorParams{TenantID: tenant, UserID: user})
	if errors.Is(err, pgx.ErrNoRows) || (err == nil && !factor.ConfirmedAt.Valid) {
		return Used{}, ErrNoFactor
	}
	if err != nil {
		return Used{}, err
	}
	attempt, err := s.limiter.Allow(ctx, ratelimit.TOTP, tenant, ratelimit.Subjects{ID: directory.UUIDString(user)})
	if err != nil {
		return Used{}, err
	}
	hashes := make([][]byte, 0, 2)
	for _, key := range s.box.DeriveAll("mfa-recovery-code") {
		hashes = append(hashes, recoveryHash(key, tenant, user, code))
	}
	n, err := q.UseRecoveryCode(ctx, dbgen.UseRecoveryCodeParams{TenantID: tenant, UserID: user, CodeHashes: hashes})
	if err != nil {
		return Used{}, err
	}
	if n == 0 {
		s.wrongCode(ctx, tenant, user)
		return Used{}, ErrInvalidCode
	}
	// The code is used up, so failing now would only cost the user a code.
	if err := attempt.Succeeded(ctx); err != nil {
		s.logger.Error("cannot reset the attempts", "tenant", logsafe.Clean(tenant), "error", err.Error())
	}
	left, err := s.RecoveryCodesLeft(ctx, tenant, user)
	if err != nil {
		s.logger.Error("cannot count the recovery codes", "tenant", logsafe.Clean(tenant), "error", err.Error())
	}
	if s.recorder != nil {
		subject := directory.UUIDString(user)
		s.recorder.Record(ctx, audit.Event{
			Tenant: tenant, Action: "user.mfa_recovery_use", Outcome: audit.Success,
			Actor: audit.Actor{Type: audit.User, ID: subject, Realm: tenant}, Target: audit.Target{Type: "user", ID: subject},
			Details: map[string]any{"codes_left": left},
		})
	}
	return Used{Kind: KindRecovery, RecoveryLeft: left}, nil
}

// recoveryHash is the keyed hash of a code, bound to the tenant and the user.
func recoveryHash(key []byte, tenant string, user pgtype.UUID, code string) []byte {
	mac := hmac.New(sha256.New, key)
	for _, part := range []string{"recovery", tenant, directory.UUIDString(user), code} {
		mac.Write([]byte(part))
		mac.Write([]byte{0})
	}
	return mac.Sum(nil)
}

// newRecoveryCode returns a random code of recoveryLength characters. The
// alphabet has 32 characters, so the low five bits of a byte are uniform.
func newRecoveryCode() string {
	var raw [recoveryLength]byte
	_, _ = rand.Read(raw[:]) // never fails
	out := make([]byte, recoveryLength)
	for i, b := range raw {
		out[i] = recoveryAlpha[b&31]
	}
	return string(out)
}

// FormatRecoveryCode writes a code in two groups of five: xxxxx-xxxxx.
func FormatRecoveryCode(code string) string {
	if len(code) != recoveryLength {
		return code
	}
	return code[:recoveryGroup] + "-" + code[recoveryGroup:]
}

// parseRecoveryCode returns the code as it is hashed: lower case, without the
// hyphen and spaces that a user may type or paste.
func parseRecoveryCode(input string) (string, bool) {
	if len(input) > maxInput+4 {
		return "", false
	}
	s := strings.ToLower(strings.NewReplacer(" ", "", "-", "").Replace(input))
	if len(s) != recoveryLength || strings.Trim(s, recoveryAlpha) != "" {
		return "", false
	}
	return s, true
}

// ParseRecoveryCode reports whether the input has the shape of a recovery code,
// which a form uses to tell it from the code of an app.
func ParseRecoveryCode(input string) bool {
	_, ok := parseRecoveryCode(input)
	return ok
}
