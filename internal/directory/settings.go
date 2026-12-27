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
	"github.com/tugrahq/tugra/internal/i18n"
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
	// MFA says whether the users need a second factor. It is off unless the
	// tenant sets it. Empty is only valid when settings are replaced: the
	// current policy then stays.
	MFA MFAPolicy
	// SecurityNotices says whether users get an email when their password,
	// second factor or email address changes, or their sessions are ended by
	// someone else. It is on unless the tenant sets it. Empty is only valid
	// when settings are replaced: the current value then stays.
	SecurityNotices NoticePolicy
	// AccountPage says whether the built-in account page is served. It is on
	// unless the tenant sets it. Empty is only valid when settings are replaced:
	// the current value then stays.
	AccountPage AccountPagePolicy
	// TokenClaims says which authorization claims go into tokens. It is both
	// roles and permissions unless the tenant sets it. Empty is only valid when
	// settings are replaced: the current value then stays.
	TokenClaims TokenClaimsPolicy
	// PersonalTokens says whether users may make personal access tokens. It is
	// off unless the tenant sets it. Empty is only valid when settings are
	// replaced: the current value then stays.
	PersonalTokens PersonalTokenPolicy
	// PersonalTokenMaxDays is the longest lifetime of a personal access token
	// in days, and 0 means that there is no maximum and a token may never
	// expire. It is 365 unless the tenant sets it. Nil is only valid when
	// settings are replaced: the current value then stays.
	PersonalTokenMaxDays *int
	// PersonalTokenPasswordChange says what a change of the password does to
	// the personal access tokens of the user: revoke them (the default) or keep
	// them. Empty is only valid when settings are replaced: the current value
	// then stays.
	PersonalTokenPasswordChange PersonalTokenPasswordPolicy
	// SuspiciousSignIn says what happens when a user signs in from a context that
	// they have not used before: nothing (the default), a notice, or a notice
	// and a second factor where it would be skipped. Empty is only valid when
	// settings are replaced: the current value then stays.
	SuspiciousSignIn SuspiciousSignInPolicy
	// SCIMEmailVerified says whether an email address that SCIM provisions
	// counts as verified. It is off unless the tenant sets it. Empty is only
	// valid when settings are replaced: the current value then stays.
	SCIMEmailVerified SCIMEmailVerifiedPolicy
	// Branding is what the built-in pages show. It is empty unless the tenant
	// sets it.
	Branding
}

// DefaultSettings are the settings of a tenant that sets none. They are also
// the defaults of the database.
var DefaultSettings = Settings{RefreshIdle: 14 * 24 * time.Hour, RefreshMax: 90 * 24 * time.Hour, SSOIdle: 8 * time.Hour, SSOMax: 24 * time.Hour, InvitationTTL: 7 * 24 * time.Hour, MFA: MFAOff, SecurityNotices: NoticesOn, AccountPage: AccountPageOn, TokenClaims: TokenClaimsFull, PersonalTokens: PersonalTokensOff, PersonalTokenMaxDays: new(DefaultPersonalTokenMaxDays), PersonalTokenPasswordChange: PersonalTokenRevoke, SuspiciousSignIn: SuspiciousOff, SCIMEmailVerified: SCIMEmailVerifiedOff, Branding: Branding{DefaultLocale: i18n.Default}}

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
	if s.MFA != "" {
		if err := ValidMFAPolicy(s.MFA); err != nil {
			return err
		}
	}
	if s.SecurityNotices != "" {
		if err := ValidNoticePolicy(s.SecurityNotices); err != nil {
			return err
		}
	}
	if s.AccountPage != "" {
		if err := ValidAccountPagePolicy(s.AccountPage); err != nil {
			return err
		}
	}
	if s.SuspiciousSignIn != "" {
		if err := ValidSuspiciousSignInPolicy(s.SuspiciousSignIn); err != nil {
			return err
		}
	}
	if s.TokenClaims != "" {
		if err := ValidTokenClaimsPolicy(s.TokenClaims); err != nil {
			return err
		}
	}
	if s.PersonalTokens != "" {
		if err := ValidPersonalTokenPolicy(s.PersonalTokens); err != nil {
			return err
		}
	}
	if s.PersonalTokenMaxDays != nil && (*s.PersonalTokenMaxDays < 0 || *s.PersonalTokenMaxDays > MaxPersonalTokenMaxDays) {
		return fmt.Errorf("%w: personal_access_token_max_days is 0 (no maximum) to %d", ErrInvalid, MaxPersonalTokenMaxDays)
	}
	if s.PersonalTokenPasswordChange != "" {
		if err := ValidPersonalTokenPasswordPolicy(s.PersonalTokenPasswordChange); err != nil {
			return err
		}
	}
	if s.SCIMEmailVerified != "" {
		if err := ValidSCIMEmailVerifiedPolicy(s.SCIMEmailVerified); err != nil {
			return err
		}
	}
	return validateBranding(s.Branding)
}

// SCIMEmailVerifiedPolicy says whether the email address of a user that SCIM
// creates or changes counts as verified.
type SCIMEmailVerifiedPolicy string

// The two values of the setting.
const (
	// SCIMEmailVerifiedOff leaves the address unverified until the user proves it.
	SCIMEmailVerifiedOff SCIMEmailVerifiedPolicy = "off"
	// SCIMEmailVerifiedOn marks the address verified: the identity source is
	// authoritative for it.
	SCIMEmailVerifiedOn SCIMEmailVerifiedPolicy = "on"
)

// ValidSCIMEmailVerifiedPolicy checks the value of the setting.
func ValidSCIMEmailVerifiedPolicy(p SCIMEmailVerifiedPolicy) error {
	if p != SCIMEmailVerifiedOn && p != SCIMEmailVerifiedOff {
		return fmt.Errorf("%w: scim_email_verified is on or off", ErrInvalid)
	}
	return nil
}

// SCIMEmailVerified says whether the tenant trusts the addresses that SCIM
// provisions.
func SCIMEmailVerified(ctx context.Context, pool *pgxpool.Pool, tenantID string) (bool, error) {
	row, err := dbgen.New(pool).TenantSettings(ctx, tenantID)
	if err != nil {
		return false, translate(err)
	}
	return SCIMEmailVerifiedPolicy(row.ScimEmailVerified) == SCIMEmailVerifiedOn, nil
}

// TokenClaimsPolicy says which authorization claims a tenant puts into tokens.
type TokenClaimsPolicy string

// The two values of the setting.
const (
	// TokenClaimsFull puts the roles and the permissions into tokens.
	TokenClaimsFull TokenClaimsPolicy = "roles_and_permissions"
	// TokenClaimsRolesOnly puts the roles into tokens and leaves the
	// permissions out.
	TokenClaimsRolesOnly TokenClaimsPolicy = "roles_only"
)

// ValidTokenClaimsPolicy checks the value of the setting.
func ValidTokenClaimsPolicy(p TokenClaimsPolicy) error {
	if p != TokenClaimsFull && p != TokenClaimsRolesOnly {
		return fmt.Errorf("%w: token_claims is roles_and_permissions or roles_only", ErrInvalid)
	}
	return nil
}

// RolesOnly says whether the tenant leaves the permissions out of tokens.
func (s Settings) RolesOnly() bool { return s.TokenClaims == TokenClaimsRolesOnly }

// AccountPagePolicy says whether a tenant serves the built-in account page.
type AccountPagePolicy string

// The two values of the setting.
const (
	AccountPageOn  AccountPagePolicy = "on"
	AccountPageOff AccountPagePolicy = "off"
)

// ValidAccountPagePolicy checks the value of the setting.
func ValidAccountPagePolicy(p AccountPagePolicy) error {
	if p != AccountPageOn && p != AccountPageOff {
		return fmt.Errorf("%w: account_page is on or off", ErrInvalid)
	}
	return nil
}

// AccountPageEnabled says whether the tenant serves the built-in account page.
func AccountPageEnabled(ctx context.Context, pool *pgxpool.Pool, tenantID string) (bool, error) {
	v, err := dbgen.New(pool).TenantAccountPage(ctx, tenantID)
	if err != nil {
		return false, translate(err)
	}
	return AccountPagePolicy(v) == AccountPageOn, nil
}

// SuspiciousSignInPolicy says what a tenant does with a sign-in from a context
// that the user has not used before.
type SuspiciousSignInPolicy string

// The values of the setting.
const (
	// SuspiciousOff does nothing, and stores nothing about where users sign in.
	SuspiciousOff SuspiciousSignInPolicy = "off"
	// SuspiciousNotify tells the user by email.
	SuspiciousNotify SuspiciousSignInPolicy = "notify"
	// SuspiciousStepUp tells the user, and asks a user who has a second factor
	// for it where it would be skipped.
	SuspiciousStepUp SuspiciousSignInPolicy = "step_up"
)

// ValidSuspiciousSignInPolicy checks the value of the setting.
func ValidSuspiciousSignInPolicy(p SuspiciousSignInPolicy) error {
	switch p {
	case SuspiciousOff, SuspiciousNotify, SuspiciousStepUp:
		return nil
	}
	return fmt.Errorf("%w: suspicious_sign_in is off, notify or step_up", ErrInvalid)
}

// GetSuspiciousSignIn returns what the tenant does with an unusual sign-in.
func GetSuspiciousSignIn(ctx context.Context, pool *pgxpool.Pool, tenantID string) (SuspiciousSignInPolicy, error) {
	v, err := dbgen.New(pool).TenantSuspiciousSignIn(ctx, tenantID)
	if err != nil {
		return "", translate(err)
	}
	return SuspiciousSignInPolicy(v), nil
}

// NoticePolicy says whether a tenant sends notices about changes to accounts.
type NoticePolicy string

// The two values of the setting.
const (
	NoticesOn  NoticePolicy = "on"
	NoticesOff NoticePolicy = "off"
)

// ValidNoticePolicy checks the value of the setting.
func ValidNoticePolicy(p NoticePolicy) error {
	if p != NoticesOn && p != NoticesOff {
		return fmt.Errorf("%w: security_notices is on or off", ErrInvalid)
	}
	return nil
}

// SecurityNoticesOn says whether the tenant sends notices about changes to
// accounts.
func SecurityNoticesOn(ctx context.Context, pool *pgxpool.Pool, tenantID string) (bool, error) {
	v, err := dbgen.New(pool).TenantSecurityNotices(ctx, tenantID)
	if err != nil {
		return false, translate(err)
	}
	return NoticePolicy(v) == NoticesOn, nil
}

// ValidMFAPolicy checks the name of a policy.
func ValidMFAPolicy(p MFAPolicy) error {
	switch p {
	case MFAOff, MFAOptional, MFARequired:
		return nil
	}
	return fmt.Errorf("%w: mfa is off, optional or required", ErrInvalid)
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
		MFA:           MFAPolicy(row.MfaPolicy),

		SecurityNotices: NoticePolicy(row.SecurityNotices),
		AccountPage:     AccountPagePolicy(row.AccountPage),
		TokenClaims:     TokenClaimsPolicy(row.TokenClaims),

		PersonalTokens:              PersonalTokenPolicy(row.PersonalAccessTokens),
		PersonalTokenMaxDays:        new(int(row.PersonalAccessTokenMaxDays)),
		PersonalTokenPasswordChange: PersonalTokenPasswordPolicy(row.PersonalAccessTokenPasswordChange),

		SuspiciousSignIn:  SuspiciousSignInPolicy(row.SuspiciousSignIn),
		SCIMEmailVerified: SCIMEmailVerifiedPolicy(row.ScimEmailVerified),
		Branding:          Branding{DefaultLocale: row.DefaultLocale},
	}
	if len(row.TokenMetadataClaims) > 0 {
		s.TokenMetadataClaims = slices.Clone(row.TokenMetadataClaims)
	}
	return s, nil
}

// UpdateSettings is ReplaceSettings without the previous policy.
func UpdateSettings(ctx context.Context, pool *pgxpool.Pool, tenantID string, s Settings) error {
	_, err := ReplaceSettings(ctx, pool, tenantID, s)
	return err
}

// ReplaceSettings replaces the settings of a tenant or of the system realm. An
// empty MFA policy keeps the current one. It returns the policy that was
// replaced, for the audit log.
func ReplaceSettings(ctx context.Context, pool *pgxpool.Pool, tenantID string, s Settings) (MFAPolicy, error) {
	if err := s.Validate(); err != nil {
		return "", err
	}
	// The file owns the tenant with its settings, but the settings of the system
	// realm on their own.
	kind, id := KindTenant, tenantID
	if tenantID == SystemTenant {
		kind = KindSettings
	}
	if tenantID == SystemTenant && s.PersonalTokens == PersonalTokensOn {
		return "", fmt.Errorf("%w: the system realm has no personal access tokens", ErrInvalid)
	}
	var previous string
	err := mutate(ctx, pool, tenantID, kind, id, func(q *dbgen.Queries) error {
		var err error
		previous, err = q.UpdateTenantSettings(ctx, dbgen.UpdateTenantSettingsParams{
			ID: tenantID, RefreshIdleSeconds: int32(s.RefreshIdle / time.Second), RefreshMaxSeconds: int32(s.RefreshMax / time.Second),
			SsoIdleSeconds: int32(s.SSOIdle / time.Second), SsoMaxSeconds: int32(s.SSOMax / time.Second),
			TokenMetadataClaims: append([]string{}, s.TokenMetadataClaims...),
			PageTitle:           s.PageTitle, Logo: s.Logo,
			InvitationTtlSeconds: invitationSeconds(s.InvitationTTL),
			MfaPolicy:            string(s.MFA),
			SecurityNotices:      string(s.SecurityNotices),
			AccountPage:          string(s.AccountPage),
			TokenClaims:          string(s.TokenClaims),

			PersonalAccessTokens:              string(s.PersonalTokens),
			PersonalAccessTokenMaxDays:        maxDays(s.PersonalTokenMaxDays),
			PersonalAccessTokenPasswordChange: string(s.PersonalTokenPasswordChange),

			SuspiciousSignIn:  string(s.SuspiciousSignIn),
			ScimEmailVerified: string(s.SCIMEmailVerified),
			DefaultLocale:     s.DefaultLocale,
		})
		return translate(err)
	})
	return MFAPolicy(previous), err
}
