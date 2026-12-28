package directory

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/tugrahq/tugra/internal/db/dbgen"
	"github.com/tugrahq/tugra/internal/identity"
	"github.com/tugrahq/tugra/internal/onetime"
)

// The outcomes of ResolveSocial.
const (
	// OutcomeSignedIn: the identity was known and its user signs in.
	OutcomeSignedIn = "signed_in"
	// OutcomeLinked: a new identity was linked to an existing user.
	OutcomeLinked = "linked"
	// OutcomeCreated: a new user was created with the new identity.
	OutcomeCreated = "created"
)

// How a new identity came to belong to its user (SocialResult.How).
const (
	// HowEmail: the verified address matched an active user.
	HowEmail = "email"
	// HowSignUp: the sign-in created the user.
	HowSignUp = "sign_up"
	// HowInvitation: the verified address matched an invited user, who is active now.
	HowInvitation = "invitation"
)

const (
	maxSubject = 255
	// providerGoogle, providerApple, providerMicrosoft and providerGitHub are the
	// fixed providers. Any other provider key is the slug of a generic OpenID
	// Connect provider.
	providerGoogle    = "google"
	providerApple     = "apple"
	providerMicrosoft = "microsoft"
	providerGitHub    = "github"
	// ProviderLDAP is the provider key of the identities that an LDAP sign-in
	// links. It has no issuer, and no generic provider may have it as a slug.
	ProviderLDAP = "ldap"
	// ProviderSlugPattern is what the key of a generic provider is made of: 3 to
	// 32 lower case letters, digits and hyphens, a letter first, no hyphen last.
	// Two hyphens in a row, and the reserved keys, are refused besides.
	ProviderSlugPattern = `^[a-z][a-z0-9-]{1,30}[a-z0-9]$`
	// resolveAttempts bounds the repeats of a resolution that lost a race.
	resolveAttempts = 3
)

var providerSlug = regexp.MustCompile(ProviderSlugPattern)

// reservedProviderKeys are the words that no generic provider may be called:
// the fixed providers, and the path segments and type names that a slug could
// be taken for.
var reservedProviderKeys = []string{providerGoogle, providerApple, providerMicrosoft, providerGitHub, ProviderLDAP, "oidc", "social", "callback", "test"}

// ReservedProviderKeys returns the words that are not valid as the slug of a
// generic provider.
func ReservedProviderKeys() []string { return slices.Clone(reservedProviderKeys) }

// IsProviderSlug reports whether key is a valid slug of a generic provider.
func IsProviderSlug(key string) bool {
	return providerSlug.MatchString(key) && !strings.Contains(key, "--") && !slices.Contains(reservedProviderKeys, key)
}

// isGeneric says that a provider key is a generic provider's.
func isGeneric(key string) bool {
	return key != providerGoogle && key != providerApple && key != providerMicrosoft && key != providerGitHub
}

var (
	// ErrSocialEmailMissing reports a sign-in whose provider gave no usable address.
	ErrSocialEmailMissing = errors.New("the provider gave no email address")
	// ErrSocialEmailNotVerified reports a sign-in whose address the provider did not verify.
	ErrSocialEmailNotVerified = errors.New("the provider did not verify the email address")
	// ErrSocialSignUpDisabled reports a sign-in of a person who has no account, at a provider that may not create one.
	ErrSocialSignUpDisabled = errors.New("sign-up with the provider is not allowed")
	// ErrSocialUserNotUsable reports a sign-in of a user who cannot sign in: suspended or deleted.
	ErrSocialUserNotUsable = errors.New("the user cannot sign in")
	// ErrSocialAccountExists reports a sign-in of a person whose verified address
	// belongs to a user already, where it is not linked by address: a generic
	// provider that may not, or an address that Google is not the authority for.
	// The person links the account on the account page.
	ErrSocialAccountExists = errors.New("an account with this address exists and is not linked by address")
	// ErrSocialAccountPrivileged reports the same for a user who holds a
	// permission of Tugra itself: such a user is never linked by address.
	ErrSocialAccountPrivileged = errors.New("the account holds permissions of Tugra and is not linked by address")
	// ErrSocialIssuerChanged reports an identity that was linked when the provider
	// had another issuer than it has now.
	ErrSocialIssuerChanged = errors.New("the issuer of the provider is not the one of the identity")
	// ErrLastSignInMethod reports a removal that would leave the user with no way to sign in.
	ErrLastSignInMethod = errors.New("the last way to sign in cannot be removed")
	// ErrIdentityTaken reports an identity at a provider that another user has
	// linked. It does not say whom.
	ErrIdentityTaken = errors.New("the identity is linked to another user")
	// ErrIdentityLinked reports an identity that the user has linked already.
	ErrIdentityLinked = errors.New("the identity is linked to this user already")

	errRetry = errors.New("repeat the resolution")
)

// SocialClaims is what a provider said about a person, after Tugra validated
// the ID token. Nothing here is trusted before that.
type SocialClaims struct {
	// Provider is google, apple or the slug of a generic provider. Subject is the
	// "sub" of the provider.
	Provider, Subject string
	// Issuer is the issuer of a generic provider as it is configured now, and
	// empty for google and apple. An identity keeps the issuer that it was linked
	// at, and a sign-in at another one is refused.
	Issuer string
	// Email is the address as the provider gave it, Name the display name if any.
	Email, Name string
	// EmailVerified says that the provider verified Email.
	EmailVerified bool
	// PrivateEmail says that Email is an Apple relay address. It decides nothing.
	PrivateEmail bool
	// HostedDomain is the hd claim of Google, empty for a consumer account and
	// for the other providers.
	HostedDomain string
}

// SocialResult says who signs in and what happened for it, for the audit event.
type SocialResult struct {
	User       User
	IdentityID pgtype.UUID
	// Outcome is OutcomeSignedIn, OutcomeLinked or OutcomeCreated.
	Outcome string
	// How is HowEmail, HowSignUp or HowInvitation for a new identity, and empty for a known one.
	How string
	// EmailVerifiedBefore says whether the address of an existing user was
	// verified before the link. False for a created user.
	EmailVerifiedBefore bool
	// PasswordCleared and SessionsEnded say that the account was cleaned up
	// because its address was never verified.
	PasswordCleared, SessionsEnded bool
}

// Identity is the account of a person at a provider, linked to a user.
type Identity struct {
	ID       pgtype.UUID
	Provider string
	// Email is the address the provider gave at the last sign-in. It is for
	// information only.
	Email                   string
	CreatedAt, LastSignInAt time.Time
}

// ResolveSocial finds, links or creates the user of a sign-in with a provider,
// in one transaction. It is the only place that links an identity or creates a
// user for one. The rules, in this order:
//
//  1. A known identity (provider and subject) signs its user in, whatever the
//     address at the provider is now. A user who is not active is refused,
//     except a deleted one: its identity is removed and the person is new.
//  2. A new identity needs an address that the provider verified.
//  3. A user with that address who holds a permission of Tugra is refused, and
//     so is a Google address that Google is not the authority for (not
//     gmail.com and no hd). Otherwise: suspended is refused; invited becomes active;
//     active with a verified address is linked; active with an unverified
//     address is linked and cleaned up (password, sessions, second factors,
//     enrolment codes and unused tokens are gone, the address is verified).
//  4. Nobody has the address: with allowSignUp a user is created, without a
//     password, username or roles; else the sign-in is refused.
//
// The errors are ErrSocialEmailMissing, ErrSocialEmailNotVerified,
// ErrSocialSignUpDisabled and ErrSocialUserNotUsable. The system realm has no
// providers and gets ErrInvalid, like a provider or a subject that is not valid.
func ResolveSocial(ctx context.Context, pool *pgxpool.Pool, tenant string, c SocialClaims, allowSignUp bool) (SocialResult, error) {
	return ResolveSocialPolicy(ctx, pool, tenant, c, SocialPolicy{AllowSignUp: allowSignUp})
}

// SocialPolicy is what a provider of a tenant says about a person that has no
// account yet.
type SocialPolicy struct {
	AllowSignUp bool
	// LinkByEmail lets a generic provider link a new identity to the existing
	// user that has the verified address. The fixed providers need no setting. A
	// user who holds a permission of Tugra is never linked this way, by any provider.
	LinkByEmail bool
	// DefaultRoles are given to a user that this sign-in creates, in the same
	// transaction, and to nobody else. A role that does not exist any more is
	// skipped.
	DefaultRoles []string
}

// ResolveSocialPolicy is ResolveSocial with the policy of the provider.
func ResolveSocialPolicy(ctx context.Context, pool *pgxpool.Pool, tenant string, c SocialClaims, policy SocialPolicy) (SocialResult, error) {
	if err := c.check(); err != nil || tenant == SystemTenant {
		if err == nil {
			err = fmt.Errorf("%w: the system realm has no sign-in providers", ErrInvalid)
		}
		return SocialResult{}, err
	}
	for range resolveAttempts {
		var res SocialResult
		err := pgx.BeginFunc(ctx, pool, func(tx pgx.Tx) (err error) {
			res, err = resolveSocial(ctx, dbgen.New(tx), tenant, c, policy)
			return err
		})
		var pgErr *pgconn.PgError
		if errors.Is(err, errRetry) || (errors.As(err, &pgErr) && pgErr.Code == "23505") {
			// Another sign-in made the user or the identity first: its rows are
			// there now. Or the identity was unlinked between two steps.
			continue
		}
		return res, err
	}
	return SocialResult{}, errors.New("directory: the social sign-in kept racing with another one")
}

func (c SocialClaims) check() error {
	if c.Provider == ProviderLDAP {
		if c.Issuer != "" {
			return fmt.Errorf("%w: ldap has no issuer", ErrInvalid)
		}
	} else {
		if isGeneric(c.Provider) && !IsProviderSlug(c.Provider) {
			return fmt.Errorf("%w: provider is google, apple, microsoft, github, ldap or the slug of a generic provider", ErrInvalid)
		}
		if isGeneric(c.Provider) != (c.Issuer != "") {
			return fmt.Errorf("%w: a generic provider has an issuer, the fixed providers have none", ErrInvalid)
		}
	}
	if c.Subject == "" || len(c.Subject) > maxSubject || !utf8.ValidString(c.Subject) || strings.ContainsFunc(c.Subject, unicode.IsControl) {
		return fmt.Errorf("%w: the subject of the provider is 1 to %d bytes without control characters", ErrInvalid, maxSubject)
	}
	return nil
}

func resolveSocial(ctx context.Context, q *dbgen.Queries, tenant string, c SocialClaims, policy SocialPolicy) (SocialResult, error) {
	email, emailErr := identity.Email(c.Email)
	known, err := q.IdentityBySubject(ctx, dbgen.IdentityBySubjectParams{TenantID: tenant, Provider: c.Provider, Subject: c.Subject})
	switch {
	case err == nil:
		if known.Issuer != c.Issuer {
			// The provider was deleted and made again under the slug, at another
			// issuer: its subjects are other people's.
			return SocialResult{}, ErrSocialIssuerChanged
		}
		res, err := signInKnown(ctx, q, tenant, known, email, emailErr)
		if errors.Is(err, errIdentityOfDeleted) {
			// The identity is of no use to anybody: the person is new.
			if err := q.DeleteIdentity(ctx, dbgen.DeleteIdentityParams{TenantID: tenant, ID: known.ID}); err != nil {
				return SocialResult{}, err
			}
			return resolveNew(ctx, q, tenant, c, email, emailErr, policy)
		}
		return res, err
	case !errors.Is(err, pgx.ErrNoRows):
		return SocialResult{}, err
	}
	return resolveNew(ctx, q, tenant, c, email, emailErr, policy)
}

// resolveNew is the sign-in with an identity that nobody has: rules 2 to 4.
func resolveNew(ctx context.Context, q *dbgen.Queries, tenant string, c SocialClaims, email string, emailErr error, policy SocialPolicy) (SocialResult, error) {
	if emailErr != nil {
		return SocialResult{}, ErrSocialEmailMissing
	}
	if !c.EmailVerified {
		return SocialResult{}, ErrSocialEmailNotVerified
	}
	row, err := q.UserByEmailForUpdate(ctx, dbgen.UserByEmailForUpdateParams{TenantID: tenant, Email: text(email)})
	switch {
	case err == nil:
		if err := mayLinkByEmail(ctx, q, tenant, row, c, email, policy); err != nil {
			return SocialResult{}, err
		}
		return linkExisting(ctx, q, tenant, row, c, email)
	case !errors.Is(err, pgx.ErrNoRows):
		return SocialResult{}, err
	}
	if !policy.AllowSignUp {
		return SocialResult{}, ErrSocialSignUpDisabled
	}
	created, err := q.CreateSocialUser(ctx, dbgen.CreateSocialUserParams{TenantID: tenant, Email: text(email), Name: displayName(c.Name)})
	if err != nil {
		return SocialResult{}, err
	}
	id, err := q.InsertIdentity(ctx, insertParams(tenant, created.ID, c, email))
	if err != nil {
		return SocialResult{}, err
	}
	if len(policy.DefaultRoles) > 0 {
		if _, err := q.AssignDefaultRoles(ctx, dbgen.AssignDefaultRolesParams{TenantID: tenant, UserID: created.ID, RoleIds: policy.DefaultRoles}); err != nil {
			return SocialResult{}, err
		}
	}
	user, err := toUser(created)
	return SocialResult{User: user, IdentityID: id, Outcome: OutcomeCreated, How: HowSignUp}, err
}

// mayLinkByEmail says whether a new identity may be linked to the user that has
// its address. No provider links to a user who holds a permission of Tugra
// itself: an address does not prove that much. A generic provider links only if
// its settings say so, because the administrator of a tenant can point it at a
// server that says anything about any address. row is locked.
func mayLinkByEmail(ctx context.Context, q *dbgen.Queries, tenant string, row dbgen.User, c SocialClaims, email string, policy SocialPolicy) error {
	if isGeneric(c.Provider) && !policy.LinkByEmail {
		return ErrSocialAccountExists
	}
	if c.Provider == providerGoogle && !googleAuthoritative(email, c.HostedDomain) {
		return ErrSocialAccountExists
	}
	held, err := holdsManagementPermission(ctx, q, tenant, row.ID)
	if err == nil && held {
		err = ErrSocialAccountPrivileged
	}
	return err
}

// HoldsManagementPermission says whether a role of the user carries a
// permission of Tugra itself. Such a user is not vouched for by anything
// weaker than their own sign-in: not by an address, not by the login page of an
// application.
func HoldsManagementPermission(ctx context.Context, pool *pgxpool.Pool, tenant string, user pgtype.UUID) (bool, error) {
	return holdsManagementPermission(ctx, dbgen.New(pool), tenant, user)
}

func holdsManagementPermission(ctx context.Context, q *dbgen.Queries, tenant string, user pgtype.UUID) (bool, error) {
	held, err := q.UserPermissions(ctx, dbgen.UserPermissionsParams{TenantID: tenant, UserID: user})
	return slices.ContainsFunc(held, func(p string) bool { return strings.HasPrefix(p, ManagementPrefix) }), err
}

// googleAuthoritative says whether Google runs the mail of an address, so that
// its holder is the account: a Gmail address, or a Google Workspace account,
// which has the hd claim. For any other address Google checked the owner once,
// when the account was made. See "Verify the Google ID token on your server
// side" in the documentation of Google Identity.
func googleAuthoritative(email, hostedDomain string) bool {
	return hostedDomain != "" || strings.HasSuffix(email, "@gmail.com")
}

// errIdentityOfDeleted says that the identity belongs to a deleted user. The
// current release removes the identities when it deletes a user; a replica of
// the previous one did not.
var errIdentityOfDeleted = errors.New("directory: the identity belongs to a deleted user")

// PurgeDeletedUserIdentities deletes the identities of deleted users, which a
// replica of the previous release leaves behind. It runs over all tenants.
func PurgeDeletedUserIdentities(ctx context.Context, pool *pgxpool.Pool) error {
	_, err := dbgen.New(pool).PurgeDeletedUserIdentities(ctx)
	return err
}

// signInKnown signs in the user of an identity that exists. The row of the
// user is locked first, so that an unlink that runs now is complete before the
// sign-in goes on.
func signInKnown(ctx context.Context, q *dbgen.Queries, tenant string, known dbgen.IdentityBySubjectRow, email string, emailErr error) (SocialResult, error) {
	row, err := q.GetUserForUpdate(ctx, dbgen.GetUserForUpdateParams{TenantID: tenant, ID: known.UserID})
	if err != nil {
		return SocialResult{}, err
	}
	if row.State == stateDeleted {
		return SocialResult{}, errIdentityOfDeleted
	}
	if row.State != stateActive {
		return SocialResult{}, ErrSocialUserNotUsable
	}
	seen := pgtype.Text{}
	if emailErr == nil {
		seen = text(email)
	}
	n, err := q.TouchIdentity(ctx, dbgen.TouchIdentityParams{TenantID: tenant, ID: known.ID, Email: seen})
	if err != nil {
		return SocialResult{}, err
	}
	if n == 0 {
		return SocialResult{}, errRetry // unlinked between the lookup and the lock
	}
	user, err := toUser(row)
	return SocialResult{User: user, IdentityID: known.ID, Outcome: OutcomeSignedIn, EmailVerifiedBefore: row.EmailVerified}, err
}

// linkExisting links a new identity to the user who holds the verified address.
// row is locked.
func linkExisting(ctx context.Context, q *dbgen.Queries, tenant string, row dbgen.User, c SocialClaims, email string) (SocialResult, error) {
	res := SocialResult{Outcome: OutcomeLinked, How: HowEmail, EmailVerifiedBefore: row.EmailVerified}
	subject := UUIDString(row.ID)
	switch {
	case row.State == stateSuspended || row.State == stateDeleted:
		return SocialResult{}, ErrSocialUserNotUsable
	case row.State == stateInvited:
		// The provider verified the address that the invitation went to: that is
		// what the link of the invitation proves.
		res.How = HowInvitation
		if _, err := q.ActivateInvitedUser(ctx, dbgen.ActivateInvitedUserParams{TenantID: tenant, ID: row.ID}); err != nil {
			return SocialResult{}, err
		}
		if err := onetime.Invalidate(ctx, q, tenant, subject, PurposeInvitation); err != nil {
			return SocialResult{}, err
		}
		if err := q.DeleteUserLinkEmails(ctx, dbgen.DeleteUserLinkEmailsParams{TenantID: tenant, UserID: row.ID}); err != nil {
			return SocialResult{}, err
		}
	case !row.EmailVerified:
		// Whoever made this account may know its password, hold sessions, personal
		// access tokens or identities, or have set up a second factor: none of it
		// may reach the person who holds the address.
		if err := cleanUnverified(ctx, q, tenant, row.ID); err != nil {
			return SocialResult{}, err
		}
		res.PasswordCleared, res.SessionsEnded = true, true
	}
	id, err := q.InsertIdentity(ctx, insertParams(tenant, row.ID, c, email))
	if err != nil {
		return SocialResult{}, err
	}
	res.IdentityID = id
	fresh, err := q.GetUser(ctx, dbgen.GetUserParams{TenantID: tenant, ID: row.ID})
	if err != nil {
		return SocialResult{}, err
	}
	res.User, err = toUser(fresh)
	return res, err
}

// cleanUnverified takes everything away from an account whose address was never
// verified, and verifies the address: the password, and everything that
// dropCredentials removes, which SCIM removes the same way. The user row is
// locked.
func cleanUnverified(ctx context.Context, q *dbgen.Queries, tenant string, id pgtype.UUID) error {
	if _, err := q.ClearUnverifiedAccount(ctx, dbgen.ClearUnverifiedAccountParams{TenantID: tenant, ID: id}); err != nil {
		return err
	}
	return dropCredentials(ctx, q, tenant, id)
}

// CleanUnverifiedAccount is the clean-up of an account whose address was never
// verified, for the caller that verifies the address: see cleanUnverified. The
// caller holds the lock of the user row.
func CleanUnverifiedAccount(ctx context.Context, q *dbgen.Queries, tenant string, id pgtype.UUID) error {
	return cleanUnverified(ctx, q, tenant, id)
}

// dropCredentials removes what somebody who made an account with an address
// that was not verified may hold, other than the password, which the caller
// clears: sessions and tokens, second factors, passkeys, links that were
// mailed, and the identities that are linked to the account. The user row is
// locked.
func dropCredentials(ctx context.Context, q *dbgen.Queries, tenant string, id pgtype.UUID) error {
	if err := dropSecondFactors(ctx, q, tenant, id); err != nil {
		return err
	}
	if err := revokePersonalTokens(ctx, q, tenant, id); err != nil {
		return err
	}
	// What they allowed an application, the owner of the address did not.
	if err := q.DeleteUserConsents(ctx, dbgen.DeleteUserConsentsParams{TenantID: tenant, UserID: id}); err != nil {
		return err
	}
	return q.DeleteUserIdentities(ctx, dbgen.DeleteUserIdentitiesParams{TenantID: tenant, UserID: id})
}

// dropSecondFactors ends the sessions of the user and removes the second
// factors, the passkeys and the one-time tokens.
func dropSecondFactors(ctx context.Context, q *dbgen.Queries, tenant string, id pgtype.UUID) error {
	if err := EndSessions(ctx, q, tenant, id); err != nil {
		return err
	}
	if _, err := q.DeleteRecoveryCodes(ctx, dbgen.DeleteRecoveryCodesParams{TenantID: tenant, UserID: id}); err != nil {
		return err
	}
	if _, err := q.DeleteTOTPFactor(ctx, dbgen.DeleteTOTPFactorParams{TenantID: tenant, UserID: id}); err != nil {
		return err
	}
	// Whoever made the account before its address was verified keeps no passkey.
	if err := q.DeleteUserPasskeys(ctx, dbgen.DeleteUserPasskeysParams{TenantID: tenant, UserID: id}); err != nil {
		return err
	}
	// Reset, verification and invitation links, and what is left of a sign-in.
	if err := onetime.Invalidate(ctx, q, tenant, UUIDString(id)); err != nil {
		return err
	}
	return q.DeleteUserLinkEmails(ctx, dbgen.DeleteUserLinkEmailsParams{TenantID: tenant, UserID: id})
}

func insertParams(tenant string, user pgtype.UUID, c SocialClaims, email string) dbgen.InsertIdentityParams {
	return dbgen.InsertIdentityParams{TenantID: tenant, UserID: user, Provider: c.Provider, Subject: c.Subject, Issuer: c.Issuer, Email: text(email)}
}

// displayName makes the name that a provider gave fit the profile of a user:
// no control characters, trimmed, at most maxName characters. It is only ever
// shown, never used to find or link anybody.
func displayName(name string) string {
	name = strings.ToValidUTF8(name, "")
	name = strings.TrimSpace(strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return -1
		}
		return r
	}, name))
	if utf8.RuneCountInString(name) > maxName {
		name = string([]rune(name)[:maxName])
	}
	return strings.TrimSpace(name)
}

// ListIdentities returns the identities linked to a user, oldest first. It
// returns ErrNotFound for a user that the tenant does not have.
func ListIdentities(ctx context.Context, pool *pgxpool.Pool, tenant string, user pgtype.UUID) ([]Identity, error) {
	q := dbgen.New(pool)
	row, err := q.GetUser(ctx, dbgen.GetUserParams{TenantID: tenant, ID: user})
	if err != nil {
		return nil, translate(err)
	}
	if row.State == stateDeleted {
		return nil, ErrNotFound
	}
	rows, err := q.ListUserIdentities(ctx, dbgen.ListUserIdentitiesParams{TenantID: tenant, UserID: user})
	if err != nil {
		return nil, err
	}
	out := make([]Identity, len(rows))
	for i, r := range rows {
		out[i] = Identity{ID: r.ID, Provider: r.Provider, Email: r.Email.String, CreatedAt: r.CreatedAt.Time, LastSignInAt: r.LastSignInAt.Time}
	}
	return out, nil
}

// UnlinkIdentity removes one identity of a user. It returns ErrNotFound if the
// user does not have it, and ErrLastSignInMethod if the user would have no way
// left to sign in (see RequireOtherSignInMethod). The row of the user is
// locked, so two unlinks at once cannot both take the second to last away. It
// does not end sessions.
func UnlinkIdentity(ctx context.Context, pool *pgxpool.Pool, tenant string, user, id pgtype.UUID) error {
	return pgx.BeginFunc(ctx, pool, func(tx pgx.Tx) error {
		q := dbgen.New(tx)
		row, err := q.GetUserForUpdate(ctx, dbgen.GetUserForUpdateParams{TenantID: tenant, ID: user})
		if err != nil {
			return translate(err)
		}
		if row.State == stateDeleted {
			return ErrNotFound
		}
		if _, err := q.GetUserIdentity(ctx, dbgen.GetUserIdentityParams{TenantID: tenant, UserID: user, ID: id}); err != nil {
			return translate(err)
		}
		if err := RequireOtherSignInMethod(ctx, q, tenant, user, SignInMethod{Kind: MethodIdentity, ID: id}); err != nil {
			return err
		}
		return affected(q.DeleteUserIdentity(ctx, dbgen.DeleteUserIdentityParams{TenantID: tenant, UserID: user, ID: id}))
	})
}

// The kinds of a way to sign in, for RequireOtherSignInMethod.
const (
	// MethodPassword is the password of the user.
	MethodPassword = "password"
	// MethodIdentity is an identity at a provider; ID is the identity.
	MethodIdentity = "identity"
	// MethodPasskey is a passkey; ID is the passkey.
	MethodPasskey = "passkey"
)

// SignInMethod names one way to sign in that is about to be removed.
type SignInMethod struct {
	// Kind is one of the Method constants.
	Kind string
	// ID names the one that goes, where a user can have several (an identity).
	ID pgtype.UUID
}

// RequireOtherSignInMethod is the one rule that keeps a user from locking
// themselves out. It returns ErrLastSignInMethod unless the user keeps at least
// one way to sign in once the given one is gone: a password, a passkey, or an
// identity at a provider. Whoever adds a way to sign in (passkeys, LDAP, OIDC, SAML) counts it
// in countMethods, and calls this before removing one of them.
//
// The caller must hold the lock of the user row (GetUserForUpdate) in the same
// transaction, and removes the method only if this returns nil.
func RequireOtherSignInMethod(ctx context.Context, q *dbgen.Queries, tenant string, user pgtype.UUID, removing SignInMethod) error {
	if removing.Kind != MethodPassword && removing.Kind != MethodIdentity && removing.Kind != MethodPasskey {
		return fmt.Errorf("%w: unknown way to sign in %q", ErrInvalid, removing.Kind)
	}
	left, err := countMethods(ctx, q, tenant, user, removing)
	if err != nil {
		return err
	}
	if left == 0 {
		return ErrLastSignInMethod
	}
	return nil
}

// countMethods counts the ways to sign in that remain without removing.
func countMethods(ctx context.Context, q *dbgen.Queries, tenant string, user pgtype.UUID, removing SignInMethod) (int, error) {
	row, err := q.GetUser(ctx, dbgen.GetUserParams{TenantID: tenant, ID: user})
	if err != nil {
		return 0, translate(err)
	}
	left := 0
	if row.PasswordHash.Valid && removing.Kind != MethodPassword {
		left++
	}
	identities, err := q.ListUserIdentities(ctx, dbgen.ListUserIdentitiesParams{TenantID: tenant, UserID: user})
	if err != nil {
		return 0, err
	}
	for _, i := range identities {
		if removing.Kind != MethodIdentity || i.ID != removing.ID {
			left++
		}
	}
	passkeys, err := q.ListPasskeys(ctx, dbgen.ListPasskeysParams{TenantID: tenant, UserID: user})
	if err != nil {
		return 0, err
	}
	for _, p := range passkeys {
		if removing.Kind != MethodPasskey || p.ID != removing.ID {
			left++
		}
	}
	return left, nil
}

// HasPassword says whether the user can sign in with a password.
func HasPassword(ctx context.Context, pool *pgxpool.Pool, tenant string, user pgtype.UUID) (bool, error) {
	row, err := dbgen.New(pool).GetUser(ctx, dbgen.GetUserParams{TenantID: tenant, ID: user})
	if err != nil {
		return false, translate(err)
	}
	return row.PasswordHash.Valid, nil
}

// LinkIdentity links an identity at a provider to a user who asked for it while
// signed in. Unlike ResolveSocial it does not look at the address: the person
// proved that they own the account at the provider, and the address there need
// not be the address here. It returns ErrIdentityTaken for an identity of
// another user, without saying whose, ErrIdentityLinked for one that the user
// has, and ErrSocialUserNotUsable for a user who is not active. It changes
// nothing else: no password, session or factor.
func LinkIdentity(ctx context.Context, pool *pgxpool.Pool, tenant string, user pgtype.UUID, c SocialClaims) (Identity, error) {
	if err := c.check(); err != nil || tenant == SystemTenant {
		if err == nil {
			err = fmt.Errorf("%w: the system realm has no sign-in providers", ErrInvalid)
		}
		return Identity{}, err
	}
	email, emailErr := identity.Email(c.Email)
	for range resolveAttempts {
		var out Identity
		err := pgx.BeginFunc(ctx, pool, func(tx pgx.Tx) error {
			var err error
			out, err = linkIdentity(ctx, dbgen.New(tx), tenant, user, c, email, emailErr)
			return err
		})
		var pgErr *pgconn.PgError
		if errors.As(err, &pgErr) && pgErr.Code == "23505" {
			continue // another link of the same identity won: look again
		}
		return out, err
	}
	return Identity{}, ErrIdentityTaken
}

func linkIdentity(ctx context.Context, q *dbgen.Queries, tenant string, user pgtype.UUID, c SocialClaims, email string, emailErr error) (Identity, error) {
	row, err := q.GetUserForUpdate(ctx, dbgen.GetUserForUpdateParams{TenantID: tenant, ID: user})
	if err != nil {
		return Identity{}, translate(err)
	}
	if row.State == stateDeleted {
		return Identity{}, ErrNotFound
	}
	if row.State != stateActive {
		return Identity{}, ErrSocialUserNotUsable
	}
	known, err := q.IdentityBySubject(ctx, dbgen.IdentityBySubjectParams{TenantID: tenant, Provider: c.Provider, Subject: c.Subject})
	switch {
	case err == nil && known.UserID == user:
		return Identity{}, ErrIdentityLinked
	case err == nil:
		other, err := q.GetUser(ctx, dbgen.GetUserParams{TenantID: tenant, ID: known.UserID})
		if err != nil {
			return Identity{}, translate(err)
		}
		if other.State != stateDeleted {
			return Identity{}, ErrIdentityTaken
		}
		// A deleted user keeps no identity: this one is free.
		if err := q.DeleteIdentity(ctx, dbgen.DeleteIdentityParams{TenantID: tenant, ID: known.ID}); err != nil {
			return Identity{}, err
		}
	case !errors.Is(err, pgx.ErrNoRows):
		return Identity{}, err
	}
	seen := pgtype.Text{}
	if emailErr == nil {
		seen = text(email)
	}
	id, err := q.InsertIdentity(ctx, dbgen.InsertIdentityParams{TenantID: tenant, UserID: user, Provider: c.Provider, Subject: c.Subject, Issuer: c.Issuer, Email: seen})
	if err != nil {
		return Identity{}, err
	}
	now := time.Now()
	return Identity{ID: id, Provider: c.Provider, Email: seen.String, CreatedAt: now, LastSignInAt: now}, nil
}

// staleMargin is how much later than an event an identity may have been linked
// and still be the one the event is about: the clock of the provider is not ours.
const staleMargin = 2 * time.Minute

// Revoked is what RevokeProviderIdentity did.
type Revoked struct {
	// Found is false when the tenant has no such identity: nobody signed in with
	// it, or it was unlinked before. Nothing else is set then.
	Found bool
	// Stale is true when the identity was linked after the event happened, so
	// it is a new consent that the event does not speak of. Nothing was changed.
	Stale bool
	// User is the user that the identity belonged to.
	User pgtype.UUID
	// Suspended is true when the identity was the user's last way to sign in, so
	// the user was suspended (not deleted) and all the sessions ended.
	Suspended bool
}

// RevokeProviderIdentity ends the link between a user and an account at a
// provider that the provider itself has ended: the person withdrew consent or
// deleted the account (an Apple server-to-server notification). It removes the
// identity, and ends the sessions and the refresh tokens that the provider
// signed in, as well as the browser sessions it signed in. The rule of
// RequireOtherSignInMethod does not stop it, because the way to sign in is gone
// whatever Tugra does: a user who is left with no other way is suspended, not
// deleted, so that an administrator can decide. Doing it twice does nothing.
//
// at is when the provider says it happened (zero if it does not say). An
// identity that was linked more than staleMargin after that is left alone: the
// person gave consent again, and an event that arrived late is not about it.
func RevokeProviderIdentity(ctx context.Context, pool *pgxpool.Pool, tenant, provider, subject string, at time.Time) (Revoked, error) {
	var out Revoked
	err := pgx.BeginFunc(ctx, pool, func(tx pgx.Tx) error {
		out = Revoked{}
		q := dbgen.New(tx)
		known, err := q.IdentityBySubject(ctx, dbgen.IdentityBySubjectParams{TenantID: tenant, Provider: provider, Subject: subject})
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		// The row of the user first, as every change to a user's ways to sign in.
		row, err := q.GetUserForUpdate(ctx, dbgen.GetUserForUpdateParams{TenantID: tenant, ID: known.UserID})
		if errors.Is(err, pgx.ErrNoRows) || (err == nil && row.State == stateDeleted) {
			return q.DeleteIdentity(ctx, dbgen.DeleteIdentityParams{TenantID: tenant, ID: known.ID})
		}
		if err != nil {
			return err
		}
		linked, err := q.ListUserIdentities(ctx, dbgen.ListUserIdentitiesParams{TenantID: tenant, UserID: row.ID})
		if err != nil {
			return err
		}
		for _, l := range linked {
			if l.ID == known.ID && !at.IsZero() && l.CreatedAt.Time.After(at.Add(staleMargin)) {
				out = Revoked{Stale: true}
				return nil
			}
		}
		left, err := countMethods(ctx, q, tenant, row.ID, SignInMethod{Kind: MethodIdentity, ID: known.ID})
		if err != nil {
			return err
		}
		n, err := q.DeleteUserIdentity(ctx, dbgen.DeleteUserIdentityParams{TenantID: tenant, UserID: row.ID, ID: known.ID})
		if err != nil {
			return err
		}
		if n == 0 { // unlinked at the same moment
			return nil
		}
		out = Revoked{Found: true, User: row.ID}
		if err := q.EndUserProviderSSOSessions(ctx, dbgen.EndUserProviderSSOSessionsParams{TenantID: tenant, UserID: row.ID, Idp: provider}); err != nil {
			return err
		}
		if err := q.EndUserProviderSessions(ctx, dbgen.EndUserProviderSessionsParams{TenantID: tenant, UserID: row.ID, Idp: provider}); err != nil {
			return err
		}
		if left == 0 && row.State == stateActive {
			out.Suspended = true
			return changeState(ctx, q, tenant, row.ID, stateSuspended)
		}
		return nil
	})
	if err != nil {
		return Revoked{}, err
	}
	return out, nil
}
