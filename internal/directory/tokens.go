package directory

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/tugrahq/tugra/internal/i18n"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/tugrahq/tugra/internal/db/dbgen"
)

// Limits of personal access tokens.
const (
	// DefaultPersonalTokenMaxDays is the longest lifetime of a token unless the
	// tenant sets another one.
	DefaultPersonalTokenMaxDays = 365
	// MaxPersonalTokenMaxDays is the largest value of the maximum and the
	// longest lifetime of a token that the tenant lets live for ever.
	MaxPersonalTokenMaxDays = 3650
	// DefaultPersonalTokenDays is the lifetime of a token that is made without
	// one, or the maximum if that is shorter.
	DefaultPersonalTokenDays = 90
	// MaxPersonalTokensPerUser is how many tokens a user may hold.
	MaxPersonalTokensPerUser = 50

	maxPersonalTokenName = 100
	maxPersonalScopes    = 100
)

var (
	// ErrPersonalTokensOff reports that the tenant does not allow personal
	// access tokens.
	ErrPersonalTokensOff = errors.New("personal access tokens are not turned on for this tenant")
	// ErrTooManyTokens reports a user who holds the most tokens that they may.
	ErrTooManyTokens = errors.New("the user holds the most personal access tokens that are allowed")
)

// PersonalTokenPolicy says whether a tenant lets its users make personal
// access tokens.
type PersonalTokenPolicy string

// The two values of the setting.
const (
	PersonalTokensOn  PersonalTokenPolicy = "on"
	PersonalTokensOff PersonalTokenPolicy = "off"
)

// ValidPersonalTokenPolicy checks the value of the setting.
func ValidPersonalTokenPolicy(p PersonalTokenPolicy) error {
	if p != PersonalTokensOn && p != PersonalTokensOff {
		return fmt.Errorf("%w: personal_access_tokens is on or off", ErrInvalid)
	}
	return nil
}

// PersonalTokenPasswordPolicy says what a change of the password does to the
// personal access tokens of the user.
type PersonalTokenPasswordPolicy string

// The two values of the setting.
const (
	PersonalTokenRevoke PersonalTokenPasswordPolicy = "revoke"
	PersonalTokenKeep   PersonalTokenPasswordPolicy = "keep"
)

// ValidPersonalTokenPasswordPolicy checks the value of the setting.
func ValidPersonalTokenPasswordPolicy(p PersonalTokenPasswordPolicy) error {
	if p != PersonalTokenRevoke && p != PersonalTokenKeep {
		return fmt.Errorf("%w: personal_access_token_password_change is revoke or keep", ErrInvalid)
	}
	return nil
}

// maxDays is the stored form of the maximum: null keeps the current value.
func maxDays(d *int) pgtype.Int4 {
	if d == nil {
		return pgtype.Int4{}
	}
	return pgtype.Int4{Int32: int32(*d), Valid: true}
}

// PersonalTokenSettings are the settings of a tenant that concern personal
// access tokens.
type PersonalTokenSettings struct {
	Enabled bool
	// MaxDays is the longest lifetime in days, 0 for no maximum.
	MaxDays        int
	RevokeOnChange bool
}

// GetPersonalTokenSettings reads the settings of the tenant.
func GetPersonalTokenSettings(ctx context.Context, pool *pgxpool.Pool, tenantID string) (PersonalTokenSettings, error) {
	row, err := dbgen.New(pool).TenantPersonalAccessTokenSettings(ctx, tenantID)
	if err != nil {
		return PersonalTokenSettings{}, translate(err)
	}
	return PersonalTokenSettings{
		Enabled:        PersonalTokenPolicy(row.PersonalAccessTokens) == PersonalTokensOn,
		MaxDays:        int(row.PersonalAccessTokenMaxDays),
		RevokeOnChange: PersonalTokenPasswordPolicy(row.PersonalAccessTokenPasswordChange) == PersonalTokenRevoke,
	}, nil
}

// PersonalToken is a personal access token without its secret.
type PersonalToken struct {
	ID     string
	UserID pgtype.UUID
	Name   string
	Scopes []string
	// ExpiresAt is the zero time for a token that never expires.
	ExpiresAt  time.Time
	CreatedAt  time.Time
	LastUsedAt time.Time
	// LastUsedIP is invalid if the token was never used.
	LastUsedIP netip.Addr
}

// Expired says whether the token has expired at now.
func (t PersonalToken) Expired(now time.Time) bool {
	return !t.ExpiresAt.IsZero() && !now.Before(t.ExpiresAt)
}

func toPersonalToken(row dbgen.PersonalAccessToken) PersonalToken {
	t := PersonalToken{ID: row.ID, UserID: row.UserID, Name: row.Name, Scopes: slices.Clone(row.Scopes), CreatedAt: row.CreatedAt.Time}
	if row.ExpiresAt.Valid {
		t.ExpiresAt = row.ExpiresAt.Time
	}
	if row.LastUsedAt.Valid {
		t.LastUsedAt = row.LastUsedAt.Time
	}
	if row.LastUsedIp != nil {
		t.LastUsedIP = *row.LastUsedIp
	}
	return t
}

// NewPersonalToken says what a user asks for.
type NewPersonalToken struct {
	Name   string
	Scopes []string
	// Days is the lifetime in days. Nil means the default, the shorter of 90
	// days and the maximum of the tenant.
	Days *int
	// Never asks for a token that does not expire, which only a tenant without
	// a maximum allows.
	Never bool
}

// TokenScopes are the OpenID Connect scopes that a personal access token may
// carry besides permissions: UserInfo answers with the claims that they give.
var TokenScopes = []string{ScopeEmail, ScopeOpenID, ScopeProfile}

// ValidPersonalTokenName checks the name that a user gives a token.
func ValidPersonalTokenName(name string) error {
	if name == "" || utf8.RuneCountInString(name) > maxPersonalTokenName || !utf8.ValidString(name) || strings.ContainsFunc(name, unicode.IsControl) || strings.TrimSpace(name) != name {
		return explain(i18n.M("reason.token_name", "max", maxPersonalTokenName), fmt.Errorf("%w: the name of a token is 1 to %d characters without control characters or space at the ends", ErrInvalid, maxPersonalTokenName))
	}
	return nil
}

// CreatePersonalToken stores a token of the user, whose secret hash is given.
// The user must be active, the tenant must allow tokens, and every scope must
// be an OpenID Connect scope of TokenScopes or a permission that the user holds
// now. The id and the hash are made by the caller, which shows the secret once.
func CreatePersonalToken(ctx context.Context, pool *pgxpool.Pool, tenantID string, userID pgtype.UUID, id string, hash []byte, in NewPersonalToken, now time.Time) (PersonalToken, error) {
	if tenantID == SystemTenant {
		return PersonalToken{}, ErrPersonalTokensOff
	}
	if err := ValidPersonalTokenName(in.Name); err != nil {
		return PersonalToken{}, err
	}
	if len(in.Scopes) == 0 || len(in.Scopes) > maxPersonalScopes {
		return PersonalToken{}, explain(i18n.M("reason.token_scopes", "max", maxPersonalScopes), fmt.Errorf("%w: a token has 1 to %d scopes", ErrInvalid, maxPersonalScopes))
	}
	scopes := slices.Compact(slices.Sorted(slices.Values(in.Scopes)))
	var row dbgen.PersonalAccessToken
	err := pgx.BeginFunc(ctx, pool, func(tx pgx.Tx) error {
		q := dbgen.New(tx)
		// The lock waits for a change of the user's state, so a suspended user
		// gets no token, and for the count below.
		state, err := q.LockUser(ctx, dbgen.LockUserParams{TenantID: tenantID, ID: userID})
		if errors.Is(err, pgx.ErrNoRows) || err == nil && state != stateActive {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		settings, err := q.TenantPersonalAccessTokenSettings(ctx, tenantID)
		if err != nil {
			return translate(err)
		}
		if PersonalTokenPolicy(settings.PersonalAccessTokens) != PersonalTokensOn {
			return ErrPersonalTokensOff
		}
		expires, err := tokenExpiry(in, int(settings.PersonalAccessTokenMaxDays), now)
		if err != nil {
			return err
		}
		held, err := q.UserPermissions(ctx, dbgen.UserPermissionsParams{TenantID: tenantID, UserID: userID})
		if err != nil {
			return err
		}
		for _, scope := range scopes {
			if !slices.Contains(TokenScopes, scope) && !slices.Contains(held, scope) {
				return explain(i18n.M("reason.token_scope_unknown", "scope", scope, "scopes", strings.Join(TokenScopes, ", ")), fmt.Errorf("%w: the scope %q is neither an OpenID Connect scope (%s) nor a permission of the user", ErrInvalid, scope, strings.Join(TokenScopes, ", ")))
			}
		}
		n, err := q.CountUserPersonalAccessTokens(ctx, dbgen.CountUserPersonalAccessTokensParams{TenantID: tenantID, UserID: userID})
		if err != nil {
			return err
		}
		if n >= MaxPersonalTokensPerUser {
			return ErrTooManyTokens
		}
		row, err = q.CreatePersonalAccessToken(ctx, dbgen.CreatePersonalAccessTokenParams{
			ID: id, TenantID: tenantID, UserID: userID, Name: in.Name, SecretHash: hash, Scopes: scopes, ExpiresAt: expires,
		})
		return err
	})
	if err != nil {
		return PersonalToken{}, err
	}
	return toPersonalToken(row), nil
}

// tokenExpiry decides when a token expires, by what was asked and the maximum
// of the tenant in days (0 for none).
func tokenExpiry(in NewPersonalToken, maxDays int, now time.Time) (pgtype.Timestamptz, error) {
	if in.Never {
		if maxDays != 0 {
			return pgtype.Timestamptz{}, explain(i18n.M("reason.token_must_expire", "days", maxDays), fmt.Errorf("%w: this tenant allows tokens for at most %d days, so a token must expire", ErrInvalid, maxDays))
		}
		if in.Days != nil {
			return pgtype.Timestamptz{}, explain(i18n.M("reason.token_never_days"), fmt.Errorf("%w: a token that never expires has no number of days", ErrInvalid))
		}
		return pgtype.Timestamptz{}, nil
	}
	days := DefaultPersonalTokenDays
	if maxDays != 0 {
		days = min(days, maxDays)
	}
	if in.Days != nil {
		days = *in.Days
		if limit := cmpMax(maxDays); days < 1 || days > limit {
			return pgtype.Timestamptz{}, explain(i18n.M("reason.token_days", "days", limit), fmt.Errorf("%w: a token lives 1 to %d days here", ErrInvalid, limit))
		}
	}
	return pgtype.Timestamptz{Time: now.Add(time.Duration(days) * 24 * time.Hour), Valid: true}, nil
}

// cmpMax is the longest lifetime in days for a maximum of the tenant, where 0
// means no maximum and the system limit applies.
func cmpMax(maxDays int) int {
	if maxDays == 0 {
		return MaxPersonalTokenMaxDays
	}
	return maxDays
}

// ListPersonalTokens returns the tokens of a user, oldest first.
func ListPersonalTokens(ctx context.Context, pool *pgxpool.Pool, tenantID string, userID pgtype.UUID) ([]PersonalToken, error) {
	rows, err := dbgen.New(pool).ListUserPersonalAccessTokens(ctx, dbgen.ListUserPersonalAccessTokensParams{TenantID: tenantID, UserID: userID})
	if err != nil {
		return nil, err
	}
	out := make([]PersonalToken, 0, len(rows))
	for _, row := range rows {
		out = append(out, toPersonalToken(row))
	}
	return out, nil
}

// RevokePersonalToken deletes one token of the user. It returns ErrNotFound if
// the user has no such token.
func RevokePersonalToken(ctx context.Context, pool *pgxpool.Pool, tenantID string, userID pgtype.UUID, id string) error {
	return affected(dbgen.New(pool).DeletePersonalAccessToken(ctx, dbgen.DeletePersonalAccessTokenParams{TenantID: tenantID, UserID: userID, ID: id}))
}

// revokePersonalTokens deletes every token of the user as part of the
// transaction of q: a suspended or deleted user has none.
func revokePersonalTokens(ctx context.Context, q *dbgen.Queries, tenantID string, userID pgtype.UUID) error {
	_, err := q.DeleteUserPersonalAccessTokens(ctx, dbgen.DeleteUserPersonalAccessTokensParams{TenantID: tenantID, UserID: userID})
	return err
}

// revokePersonalTokensOnPasswordChange deletes the tokens of the user if the
// tenant asks for it, as part of the transaction of q that changes the
// password.
func revokePersonalTokensOnPasswordChange(ctx context.Context, q *dbgen.Queries, tenantID string, userID pgtype.UUID) error {
	settings, err := q.TenantPersonalAccessTokenSettings(ctx, tenantID)
	if err != nil {
		return translate(err)
	}
	if PersonalTokenPasswordPolicy(settings.PersonalAccessTokenPasswordChange) != PersonalTokenRevoke {
		return nil
	}
	return revokePersonalTokens(ctx, q, tenantID, userID)
}

// PersonalTokenLookup is what the authentication of a token needs, read in one
// query: the token with the state of its user and the setting of its tenant.
type PersonalTokenLookup struct {
	PersonalToken
	Tenant     string
	SecretHash []byte
	UserState  string
	Enabled    bool
}

// LookupPersonalToken reads a token by its id, from any tenant: the id is
// unique, and the caller compares the tenant of the token with its realm. It
// returns ErrNotFound for an id that no token has.
func LookupPersonalToken(ctx context.Context, pool *pgxpool.Pool, id string) (PersonalTokenLookup, error) {
	row, err := dbgen.New(pool).PersonalAccessTokenByID(ctx, id)
	if err != nil {
		return PersonalTokenLookup{}, translate(err)
	}
	l := PersonalTokenLookup{
		PersonalToken: PersonalToken{ID: row.ID, UserID: row.UserID, Name: row.Name, Scopes: slices.Clone(row.Scopes)},
		Tenant:        row.TenantID, SecretHash: row.SecretHash, UserState: row.UserState,
		Enabled: PersonalTokenPolicy(row.Feature) == PersonalTokensOn,
	}
	if row.ExpiresAt.Valid {
		l.ExpiresAt = row.ExpiresAt.Time
	}
	return l, nil
}

// IsActive says whether the owner of the token may use it.
func (l PersonalTokenLookup) IsActive() bool { return l.UserState == stateActive }

// TouchPersonalToken records a use of the token from ip, at most once a minute.
// It reports whether it was the first use ever, and whether it wrote at all.
func TouchPersonalToken(ctx context.Context, pool *pgxpool.Pool, tenantID, id string, ip netip.Addr) (first, wrote bool, err error) {
	var addr *netip.Addr
	if ip.IsValid() {
		addr = &ip
	}
	first, err = dbgen.New(pool).TouchPersonalAccessToken(ctx, dbgen.TouchPersonalAccessTokenParams{TenantID: tenantID, TokenID: id, Ip: addr})
	if errors.Is(err, pgx.ErrNoRows) {
		return false, false, nil
	}
	return first, err == nil, err
}

// PersonalTokenAccess returns what a token may do now: the permissions that its
// scopes name and its user holds at this moment. A scope that is not a
// permission of the user, whether it never was or the role went away, gives
// nothing, so a token never has more than its user.
func PersonalTokenAccess(ctx context.Context, pool *pgxpool.Pool, tenantID string, userID pgtype.UUID, scopes []string) (Access, error) {
	access, err := UserAccess(ctx, pool, tenantID, userID)
	if err != nil {
		return Access{}, err
	}
	held := access.Permissions
	access.Permissions = nil
	for _, p := range held {
		if slices.Contains(scopes, p) {
			access.Permissions = append(access.Permissions, p)
		}
	}
	return access, nil
}
