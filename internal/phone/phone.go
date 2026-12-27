// Package phone keeps the phone number of a user and proves it. A user adds a
// number, gets a code of six digits by text message, and types it. The code is
// kept only as a keyed hash, works once for 10 minutes and is discarded after
// five wrong tries. The messages go through internal/sms, so without a
// configured webhook the feature is off.
//
// A verified number is the number of one user of the tenant. This package only
// proves the number; it is no way to sign in and no second factor (a text
// message is a weak proof, see docs/decisions.md). The number reaches
// applications as the claims phone_number and phone_number_verified.
package phone

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/tugrahq/tugra/internal/db/dbgen"
	"github.com/tugrahq/tugra/internal/directory"
	"github.com/tugrahq/tugra/internal/i18n"
	"github.com/tugrahq/tugra/internal/ratelimit"
	"github.com/tugrahq/tugra/internal/sms"
)

const (
	// TTL is how long a code works.
	TTL = 10 * time.Minute
	// MaxFailures is how many wrong tries a code allows. The next one finds it
	// discarded.
	MaxFailures = 5
	// digits is the length of a code. Six digits and five tries are a chance of
	// five in a million; the limits per user and per hour bound the rest.
	digits = 6
	// MaxRaw is the longest text of a number that is read, with its separators.
	MaxRaw = 32
)

var (
	// ErrInvalidCode reports a code that is wrong, expired, used, discarded or
	// of a number that has changed. The cases are not told apart.
	ErrInvalidCode = errors.New("the code is invalid, expired or used")
	// ErrNoPhone reports that the user has no phone number.
	ErrNoPhone = errors.New("the user has no phone number")
	// ErrAlreadyVerified reports that there is nothing to verify.
	ErrAlreadyVerified = errors.New("the phone number is already verified")
)

// Number is the phone number of a user.
type Number struct {
	// E164 is the number as +, the country code and the number, digits only.
	E164     string
	Verified bool
}

// Normalize reads a phone number in international form and returns it in the
// form of E.164: a plus sign and 7 to 15 digits, the first not zero. Spaces,
// hyphens, dots and round brackets between the digits are dropped. Anything
// else is an error that names no part of the input.
func Normalize(raw string) (string, error) {
	if len(raw) > MaxRaw {
		return "", errBadNumber
	}
	raw = strings.Trim(raw, " ")
	var b strings.Builder
	for i, r := range raw {
		switch {
		case r == '+' && i == 0 && b.Len() == 0:
			b.WriteByte('+')
		case r >= '0' && r <= '9':
			b.WriteRune(r)
		case r == ' ' || r == '-' || r == '.' || r == '(' || r == ')':
		default:
			return "", errBadNumber
		}
	}
	s := b.String()
	if len(s) < 8 || len(s) > 16 || s[0] != '+' || s[1] == '0' {
		return "", errBadNumber
	}
	return s, nil
}

var errBadNumber = fmt.Errorf("%w: a phone number is written with its country code, such as +90 555 123 45 67", directory.ErrInvalid)

// Options are what a Service needs. All of them are required.
type Options struct {
	Pool    *pgxpool.Pool
	SMS     *sms.Store
	Queue   *sms.Queue
	Limiter *ratelimit.Limiter
	// Key makes the hashes of the codes: without it a copy of the table could be
	// searched for the million codes.
	Key    []byte
	Logger *slog.Logger
}

// Service sets and proves phone numbers.
type Service struct{ o Options }

// New returns a Service.
func New(o Options) *Service { return &Service{o: o} }

// Offered says whether the installation can send a code, so that a page offers
// the feature.
func (s *Service) Offered(ctx context.Context) bool {
	ok, err := s.o.SMS.Enabled(ctx)
	if err != nil {
		s.o.Logger.Error("cannot read the SMS settings", "error", err.Error())
	}
	return ok
}

// Get returns the number of the user, or ErrNoPhone.
func (s *Service) Get(ctx context.Context, tenant string, user pgtype.UUID) (Number, error) {
	row, err := dbgen.New(s.o.Pool).GetUserPhone(ctx, dbgen.GetUserPhoneParams{TenantID: tenant, UserID: user})
	if errors.Is(err, pgx.ErrNoRows) {
		return Number{}, ErrNoPhone
	}
	return Number{E164: row.Phone, Verified: row.Verified}, err
}

// Set gives the user a number. A number that differs from the current one is
// not verified, and ends the code and the messages that wait for the old one. The
// same number again changes nothing. It returns directory.ErrNotFound for a
// user who does not exist or is deleted, and directory.ErrInvalid for a text
// that is no number. Another user may have verified the number already: that is
// not told here, so that nobody can look for the numbers of others.
func (s *Service) Set(ctx context.Context, tenant string, user pgtype.UUID, raw string) (Number, error) {
	phone, err := Normalize(raw)
	if err != nil {
		return Number{}, err
	}
	if tenant == directory.SystemTenant {
		return Number{}, fmt.Errorf("%w: the system realm has no phone numbers", directory.ErrInvalid)
	}
	var out Number
	err = pgx.BeginFunc(ctx, s.o.Pool, func(tx pgx.Tx) error {
		q := dbgen.New(tx)
		if err := lockLive(ctx, q, tenant, user); err != nil {
			return err
		}
		old, err := q.LockUserPhone(ctx, dbgen.LockUserPhoneParams{TenantID: tenant, UserID: user})
		switch {
		case err == nil && old.Phone == phone:
			out = Number{E164: phone, Verified: old.Verified}
			return nil
		case err != nil && !errors.Is(err, pgx.ErrNoRows):
			return err
		}
		if err := q.SetUserPhone(ctx, dbgen.SetUserPhoneParams{TenantID: tenant, UserID: user, Phone: phone}); err != nil {
			return err
		}
		out = Number{E164: phone}
		return forget(ctx, q, tenant, user)
	})
	return out, err
}

// Clear removes the number of the user, with its code and waiting messages. It
// returns ErrNoPhone if there is none.
func (s *Service) Clear(ctx context.Context, tenant string, user pgtype.UUID) error {
	return pgx.BeginFunc(ctx, s.o.Pool, func(tx pgx.Tx) error {
		q := dbgen.New(tx)
		if err := lockLive(ctx, q, tenant, user); err != nil {
			return err
		}
		n, err := q.DeleteUserPhone(ctx, dbgen.DeleteUserPhoneParams{TenantID: tenant, UserID: user})
		if err != nil {
			return err
		}
		if n == 0 {
			return ErrNoPhone
		}
		return forget(ctx, q, tenant, user)
	})
}

func lockLive(ctx context.Context, q *dbgen.Queries, tenant string, user pgtype.UUID) error {
	state, err := q.LockUser(ctx, dbgen.LockUserParams{TenantID: tenant, ID: user})
	if errors.Is(err, pgx.ErrNoRows) || (err == nil && state == "deleted") {
		return directory.ErrNotFound
	}
	return err
}

// forget ends the code and the waiting messages of a user.
func forget(ctx context.Context, q *dbgen.Queries, tenant string, user pgtype.UUID) error {
	if _, err := q.DeletePhoneCode(ctx, dbgen.DeletePhoneCodeParams{TenantID: tenant, UserID: user}); err != nil {
		return err
	}
	return q.DeleteUserSMS(ctx, dbgen.DeleteUserSMSParams{TenantID: tenant, UserID: user})
}

// Send sends a new code to the number of the user, which ends the older one.
// source is the address of the caller, which may be invalid if it is not known.
// A number that another user of the tenant has verified gets no message, and
// the answer is the same as for a number that does: nobody can find out who
// holds a number. It returns sms.ErrNotConfigured, ErrNoPhone,
// ErrAlreadyVerified, sms.ErrNoRecipient or a *ratelimit.LimitedError.
func (s *Service) Send(ctx context.Context, tenant string, user pgtype.UUID, source netip.Addr) error {
	if ok, err := s.o.SMS.Enabled(ctx); err != nil {
		return err
	} else if !ok {
		return sms.ErrNotConfigured
	}
	number, err := s.Get(ctx, tenant, user)
	if err != nil {
		return err
	}
	if number.Verified {
		return ErrAlreadyVerified
	}
	// Both before anything is written or sent. The hourly rules are counted
	// first, so a caller over the daily cap still uses its hour.
	who := ratelimit.Subjects{User: directory.UUIDString(user), Address: number.E164, Source: source}
	for _, purpose := range []ratelimit.Purpose{ratelimit.PhoneCode, ratelimit.PhoneCodeDaily} {
		if _, err := s.o.Limiter.Allow(ctx, purpose, tenant, who); err != nil {
			return err
		}
	}
	taken, err := dbgen.New(s.o.Pool).PhoneVerifiedByOther(ctx, dbgen.PhoneVerifiedByOtherParams{TenantID: tenant, Phone: number.E164, UserID: user})
	if err != nil || taken > 0 {
		return err
	}
	code := newCode()
	err = dbgen.New(s.o.Pool).PutPhoneCode(ctx, dbgen.PutPhoneCodeParams{
		TenantID: tenant, UserID: user, Phone: number.E164, CodeHash: s.hash(tenant, user, number.E164, code), TtlSeconds: TTL.Seconds(),
	})
	if err != nil {
		return err
	}
	locale, err := dbgen.New(s.o.Pool).MessageLocale(ctx, dbgen.MessageLocaleParams{TenantID: tenant, ID: user})
	if err != nil {
		return err
	}
	return s.o.Queue.Enqueue(ctx, sms.Text{Tenant: tenant, User: user, Text: message(locale, s.brand(ctx, tenant), code), TTL: TTL})
}

func message(locale, name, code string) string {
	var b strings.Builder
	if name = strings.TrimSpace(name); name != "" {
		b.WriteString(strings.Map(func(r rune) rune {
			if r < ' ' || r == 0x7f {
				return -1
			}
			return r
		}, name))
		b.WriteString(": ")
	}
	b.WriteString(i18n.Text(locale, i18n.M("sms.code", "code", code)))
	return b.String()
}

// Verify checks the code that was sent to the current number of the user and, if
// it is right, marks the number verified. A wrong code counts, and the fifth
// wrong one discards the code. It returns ErrInvalidCode, ErrNoPhone or a
// *ratelimit.LimitedError.
func (s *Service) Verify(ctx context.Context, tenant string, user pgtype.UUID, input string) error {
	given, ok := normaliseCode(input)
	if !ok {
		return ErrInvalidCode // not a guess
	}
	if _, err := s.o.Limiter.Allow(ctx, ratelimit.PhoneProof, tenant, ratelimit.Subjects{User: directory.UUIDString(user)}); err != nil {
		return err
	}
	var wrong, taken bool
	err := pgx.BeginFunc(ctx, s.o.Pool, func(tx pgx.Tx) error {
		q := dbgen.New(tx)
		if err := lockLive(ctx, q, tenant, user); err != nil {
			return ErrInvalidCode
		}
		number, err := q.LockUserPhone(ctx, dbgen.LockUserPhoneParams{TenantID: tenant, UserID: user})
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNoPhone
		}
		if err != nil {
			return err
		}
		row, err := q.LockPhoneCode(ctx, dbgen.LockPhoneCodeParams{TenantID: tenant, UserID: user})
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrInvalidCode
		}
		if err != nil {
			return err
		}
		if number.Verified || row.Phone != number.Phone || !hmac.Equal(row.CodeHash, s.hash(tenant, user, number.Phone, given)) {
			if row.Failures+1 >= MaxFailures {
				_, err = q.DeletePhoneCode(ctx, dbgen.DeletePhoneCodeParams{TenantID: tenant, UserID: user})
			} else {
				err = q.FailPhoneCode(ctx, dbgen.FailPhoneCodeParams{TenantID: tenant, UserID: user})
			}
			wrong = true // the count is written, so the transaction ends without an error
			return err
		}
		// The code is used up with the number marked, or not at all.
		if err := forget(ctx, q, tenant, user); err != nil {
			return err
		}
		_, err = q.VerifyUserPhone(ctx, dbgen.VerifyUserPhoneParams{TenantID: tenant, UserID: user, Phone: number.Phone})
		var pgErr *pgconn.PgError
		if errors.As(err, &pgErr) && pgErr.Code == "23505" {
			taken = true // another user verified the number first
			return err
		}
		return err
	})
	switch {
	case taken:
		// The transaction ended without the mark. The code is gone, like one that
		// was used, and the answer is the one of a wrong code.
		if err := s.drop(ctx, tenant, user); err != nil {
			return err
		}
		return ErrInvalidCode
	case err != nil:
		return err
	case wrong:
		return ErrInvalidCode
	}
	return nil
}

func (s *Service) drop(ctx context.Context, tenant string, user pgtype.UUID) error {
	return pgx.BeginFunc(ctx, s.o.Pool, func(tx pgx.Tx) error { return forget(ctx, dbgen.New(tx), tenant, user) })
}

// Purge deletes the codes that expired.
func (s *Service) Purge(ctx context.Context) error {
	_, err := dbgen.New(s.o.Pool).PurgePhoneCodes(ctx)
	return err
}

// hash is a keyed hash of a code, bound to the tenant, the user and the number.
func (s *Service) hash(tenant string, user pgtype.UUID, phone, code string) []byte {
	mac := hmac.New(sha256.New, s.o.Key)
	for _, part := range []string{"phone-code", tenant, directory.UUIDString(user), phone, code} {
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

// normaliseCode returns the digits of a code as a user types it: spaces and
// hyphens between digits are dropped. ok is false for anything that cannot be a
// code.
func normaliseCode(input string) (string, bool) {
	if len(input) > 2*digits {
		return "", false
	}
	var out []byte
	for i := 0; i < len(input); i++ {
		switch c := input[i]; {
		case c >= '0' && c <= '9':
			out = append(out, c)
		case c == ' ' || c == '-':
		default:
			return "", false
		}
	}
	return string(out), len(out) == digits
}

// brand returns the title of the pages of the tenant, which opens the message
// so that the user knows what it is for. It is empty if the tenant has none.
func (s *Service) brand(ctx context.Context, tenant string) string {
	b, err := directory.GetBranding(ctx, s.o.Pool, tenant)
	if err != nil {
		return ""
	}
	return b.PageTitle
}
