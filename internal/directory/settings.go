package directory

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/tugrahq/tugra/internal/db/dbgen"
)

// Limits of the refresh token lifetimes. The database checks them too.
const (
	minRefreshIdle = time.Minute
	maxRefreshMax  = 365 * 24 * time.Hour

	// Limits of the lifetime of an invitation.
	MinInvitationTTL = 5 * time.Minute
	MaxInvitationTTL = 30 * 24 * time.Hour

	maxMetadataKeys      = 50
	maxMetadataKeyLength = 128
)

// Settings are the settings of a tenant.
type Settings struct {
	// RefreshIdle is how long a refresh token stays valid without use. It is 14
	// days unless the tenant sets it.
	RefreshIdle time.Duration
	// RefreshMax is how long a session can be refreshed after sign-in, whatever
	// its use. It is 90 days unless the tenant sets it.
	RefreshMax time.Duration
	// SSOIdle is how long a single sign-on session in a browser stays valid
	// without use. It is 8 hours unless the tenant sets it.
	SSOIdle time.Duration
	// SSOMax is how long a single sign-on session lasts after sign-in, whatever
	// its use. It is 24 hours unless the tenant sets it.
	SSOMax time.Duration
	// InvitationTTL is how long the link of an invitation works. It is 7 days
	// unless the tenant sets it; zero means that.
	InvitationTTL time.Duration
	// TokenMetadataClaims are the keys of the user's metadata that go into
	// access tokens, ID tokens and UserInfo. It is empty unless the tenant sets
	// it, and then no metadata goes into tokens.
	TokenMetadataClaims []string
	// Branding is what the built-in pages show. It is empty unless the tenant
	// sets it.
	Branding
}

// DefaultSettings are the settings of a tenant that sets none. They are also
// the defaults of the database.
var DefaultSettings = Settings{RefreshIdle: 14 * 24 * time.Hour, RefreshMax: 90 * 24 * time.Hour, SSOIdle: 8 * time.Hour, SSOMax: 24 * time.Hour, InvitationTTL: 7 * 24 * time.Hour}

// Validate checks the limits of the settings.
func (s Settings) Validate() error {
	if s.RefreshIdle < minRefreshIdle || s.RefreshMax < s.RefreshIdle || s.RefreshMax > maxRefreshMax ||
		s.RefreshIdle%time.Second != 0 || s.RefreshMax%time.Second != 0 {
		return fmt.Errorf("%w: the refresh token idle lifetime is at least a minute, the maximum is not shorter and at most 365 days, both in whole seconds", ErrInvalid)
	}
	if s.SSOIdle < minRefreshIdle || s.SSOMax < s.SSOIdle || s.SSOMax > maxRefreshMax ||
		s.SSOIdle%time.Second != 0 || s.SSOMax%time.Second != 0 {
		return fmt.Errorf("%w: the single sign-on idle lifetime is at least a minute, the maximum is not shorter and at most 365 days, both in whole seconds", ErrInvalid)
	}
	if s.InvitationTTL != 0 {
		if err := ValidInvitationTTL(s.InvitationTTL); err != nil {
			return err
		}
	}
	if err := validateMetadataKeys(s.TokenMetadataClaims); err != nil {
		return err
	}
	return validateBranding(s.Branding)
}

// ValidInvitationTTL checks the lifetime of an invitation.
func ValidInvitationTTL(ttl time.Duration) error {
	if ttl < MinInvitationTTL || ttl > MaxInvitationTTL || ttl%time.Second != 0 {
		return fmt.Errorf("%w: an invitation works for 5 minutes to 30 days, in whole seconds", ErrInvalid)
	}
	return nil
}

// invitationSeconds is the stored form of the lifetime.
func invitationSeconds(ttl time.Duration) int32 {
	if ttl == 0 {
		ttl = DefaultSettings.InvitationTTL
	}
	return int32(ttl / time.Second)
}

// SelectMetadata returns the entries of a user's metadata that the tenant puts
// into tokens, or nil if there are none.
func (s Settings) SelectMetadata(metadata map[string]any) map[string]any {
	var out map[string]any
	for _, key := range s.TokenMetadataClaims {
		if value, ok := metadata[key]; ok {
			if out == nil {
				out = map[string]any{}
			}
			out[key] = value
		}
	}
	return out
}

func validateMetadataKeys(keys []string) error {
	if len(keys) > maxMetadataKeys {
		return fmt.Errorf("%w: token_metadata_claims lists at most %d keys", ErrInvalid, maxMetadataKeys)
	}
	seen := map[string]bool{}
	for _, key := range keys {
		if key == "" || len(key) > maxMetadataKeyLength || !utf8.ValidString(key) || strings.ContainsFunc(key, unicode.IsControl) {
			return fmt.Errorf("%w: a key of token_metadata_claims is 1 to %d characters without control characters", ErrInvalid, maxMetadataKeyLength)
		}
		if seen[key] {
			return fmt.Errorf("%w: token_metadata_claims lists %q twice", ErrInvalid, key)
		}
		seen[key] = true
	}
	return nil
}

// GetSettings returns the settings of a tenant.
func GetSettings(ctx context.Context, pool *pgxpool.Pool, tenantID string) (Settings, error) {
	s, err := GetSessionSettings(ctx, pool, tenantID)
	if err != nil {
		return Settings{}, err
	}
	s.Branding, err = GetBranding(ctx, pool, tenantID)
	if err != nil {
		return Settings{}, err
	}
	return s, nil
}

// GetSessionSettings is GetSettings without the branding, for sessions and
// tokens: a logo can be large, and they do not need it.
func GetSessionSettings(ctx context.Context, pool *pgxpool.Pool, tenantID string) (Settings, error) {
	row, err := dbgen.New(pool).TenantSettings(ctx, tenantID)
	if err != nil {
		return Settings{}, translate(err)
	}
	s := Settings{
		RefreshIdle: time.Duration(row.RefreshIdleSeconds) * time.Second,
		RefreshMax:  time.Duration(row.RefreshMaxSeconds) * time.Second,
		SSOIdle:     time.Duration(row.SsoIdleSeconds) * time.Second,
		SSOMax:      time.Duration(row.SsoMaxSeconds) * time.Second,

		InvitationTTL: time.Duration(row.InvitationTtlSeconds) * time.Second,
	}
	if len(row.TokenMetadataClaims) > 0 {
		s.TokenMetadataClaims = slices.Clone(row.TokenMetadataClaims)
	}
	return s, nil
}

// UpdateSettings replaces the settings of a tenant.
func UpdateSettings(ctx context.Context, pool *pgxpool.Pool, tenantID string, s Settings) error {
	if err := s.Validate(); err != nil {
		return err
	}
	return mutate(ctx, pool, tenantID, KindTenant, tenantID, func(q *dbgen.Queries) error {
		return affected(q.UpdateTenantSettings(ctx, dbgen.UpdateTenantSettingsParams{
			ID: tenantID, RefreshIdleSeconds: int32(s.RefreshIdle / time.Second), RefreshMaxSeconds: int32(s.RefreshMax / time.Second),
			SsoIdleSeconds: int32(s.SSOIdle / time.Second), SsoMaxSeconds: int32(s.SSOMax / time.Second),
			TokenMetadataClaims: append([]string{}, s.TokenMetadataClaims...),
			PageTitle:           s.PageTitle, Logo: s.Logo,
			InvitationTtlSeconds: invitationSeconds(s.InvitationTTL),
		}))
	})
}
