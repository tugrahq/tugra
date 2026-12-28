package directory

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/tugrahq/tugra/internal/i18n"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/tugrahq/tugra/internal/db/dbgen"
	"github.com/tugrahq/tugra/internal/identity"
	"github.com/tugrahq/tugra/internal/onetime"
	"github.com/tugrahq/tugra/internal/password"
)

const (
	stateInvited   = "invited"
	stateActive    = "active"
	stateSuspended = "suspended"
	stateDeleted   = "deleted"

	minPassword      = 8
	minAdminPassword = 12
	maxPasswordBytes = 1024
	maxName          = 200
	maxMetadataBytes = 16 * 1024 // selected keys end up in tokens
)

var (
	// ErrInvalid marks input the caller has to correct.
	ErrInvalid = errors.New("invalid input")
	// ErrIdentifierTaken reports an email or username already used in the tenant.
	ErrIdentifierTaken = errors.New("email or username is already in use")
)

// Profile is the editable part of a user.
type Profile struct {
	Email, Username, Name string
	Metadata              map[string]any
}

// NewUser describes a user to create. Without a password the user is invited.
type NewUser struct {
	Profile
	Password string
}

// User is an account in a tenant.
type User struct {
	Profile
	ID    pgtype.UUID
	State string
	// EmailVerified says that the email address is verified.
	EmailVerified bool
	// ExternalID is the identifier that an identity source (SCIM) gave the user.
	ExternalID           string
	CreatedAt, UpdatedAt time.Time
	// SessionEpoch counts how often the sessions of the user ended. A sign-in
	// opens its session only if the count is still the one that it read.
	SessionEpoch int64 `json:"-"`
}

// CreateUser adds a user to a tenant.
func CreateUser(ctx context.Context, pool *pgxpool.Pool, tenantID string, user NewUser) (User, error) {
	return insertUser(ctx, dbgen.New(pool), tenantID, user)
}

func insertUser(ctx context.Context, q *dbgen.Queries, tenantID string, user NewUser) (User, error) {
	fields, err := user.fields()
	if err != nil {
		return User{}, err
	}
	params := dbgen.CreateUserParams{
		TenantID: tenantID, State: stateInvited,
		Email: fields.email, Username: fields.username, Name: fields.name, Metadata: fields.metadata,
	}
	if user.Password != "" {
		hash, err := hashPassword(ctx, tenantID, user.Password)
		if err != nil {
			return User{}, err
		}
		params.PasswordHash, params.State = text(hash), stateActive
	}
	row, err := q.CreateUser(ctx, params)
	if err != nil {
		return User{}, translate(err)
	}
	return toUser(row)
}

// hashPassword checks the password against the policy of the tenant and hashes it.
func hashPassword(ctx context.Context, tenantID, secret string) (string, error) {
	minimum := minPassword
	if tenantID == SystemTenant {
		minimum = minAdminPassword
	}
	if utf8.RuneCountInString(secret) < minimum || len(secret) > maxPasswordBytes {
		return "", explain(i18n.M("reason.password_length", "min", minimum, "max", maxPasswordBytes),
			fmt.Errorf("%w: the password needs at least %d characters and at most %d bytes", ErrInvalid, minimum, maxPasswordBytes))
	}
	return password.Hash(ctx, secret)
}

// PurposePasswordReset is the purpose of the one-time token of a reset link.
// The token holds the EmailAddressHash of the address that got it.
const PurposePasswordReset = "password_reset"

// ResetPassword uses up the token of a reset link and gives its user the new
// password, in one transaction. It ends every session of the user, and when the
// address was not verified before, also removes what dropCredentials removes. It returns
// ErrInvalid for a password that the policy refuses, which leaves the token
// unused, and onetime.ErrInvalid for a token that does not work, including one
// of a user who is not active or has another address by now.
func ResetPassword(ctx context.Context, pool *pgxpool.Pool, tenantID, token, secret string) (User, error) {
	hash, err := hashPassword(ctx, tenantID, secret)
	if err != nil {
		return User{}, err
	}
	var row dbgen.User
	err = pgx.BeginFunc(ctx, pool, func(tx pgx.Tx) error {
		q := dbgen.New(tx)
		used, err := onetime.Consume(ctx, q, tenantID, PurposePasswordReset, token)
		if err != nil {
			return err
		}
		var id pgtype.UUID
		if err := id.Scan(used.Subject); err != nil {
			return onetime.ErrInvalid
		}
		before, err := q.GetUserForUpdate(ctx, dbgen.GetUserForUpdateParams{TenantID: tenantID, ID: id})
		if err == nil {
			row, err = q.ResetUserPassword(ctx, dbgen.ResetUserPasswordParams{TenantID: tenantID, ID: id, PasswordHash: text(hash), AddressHash: used.Data})
		}
		if errors.Is(err, pgx.ErrNoRows) {
			return onetime.ErrInvalid
		}
		if err != nil {
			return err
		}
		if err := revokePersonalTokensOnPasswordChange(ctx, q, tenantID, id); err != nil {
			return err
		}
		if before.EmailVerified {
			return EndSessions(ctx, q, tenantID, id)
		}
		// The link verified the address. Whoever made the account before that
		// keeps nothing but what the new password gives the person who holds it.
		return dropCredentials(ctx, q, tenantID, id)
	})
	if err != nil {
		return User{}, err
	}
	return toUser(row)
}

// PurposeInvitation is the purpose of the one-time token of an invitation. The
// token holds the EmailAddressHash of the address that got it.
const PurposeInvitation = "invitation"

// AcceptInvitation uses up the token of an invitation, gives its user the
// password and makes the user active, in one transaction. It returns ErrInvalid
// for a password that the policy refuses, which leaves the token unused, and
// onetime.ErrInvalid for a token that does not work, including one of a user who
// is not invited anymore or has another address by now.
func AcceptInvitation(ctx context.Context, pool *pgxpool.Pool, tenantID, token, secret string) (User, error) {
	hash, err := hashPassword(ctx, tenantID, secret)
	if err != nil {
		return User{}, err
	}
	var row dbgen.User
	err = pgx.BeginFunc(ctx, pool, func(tx pgx.Tx) error {
		q := dbgen.New(tx)
		used, err := onetime.Consume(ctx, q, tenantID, PurposeInvitation, token)
		if err != nil {
			return err
		}
		var id pgtype.UUID
		if err := id.Scan(used.Subject); err != nil {
			return onetime.ErrInvalid
		}
		row, err = q.AcceptInvitation(ctx, dbgen.AcceptInvitationParams{TenantID: tenantID, ID: id, PasswordHash: text(hash), AddressHash: used.Data})
		if errors.Is(err, pgx.ErrNoRows) {
			return onetime.ErrInvalid
		}
		return err
	})
	if err != nil {
		return User{}, err
	}
	return toUser(row)
}

// CreateInvitedUser adds an invited user with the roles, all or nothing.
func CreateInvitedUser(ctx context.Context, pool *pgxpool.Pool, tenantID string, profile Profile, roles []string) (User, error) {
	var user User
	err := pgx.BeginFunc(ctx, pool, func(tx pgx.Tx) error {
		q := dbgen.New(tx)
		var err error
		if user, err = insertUser(ctx, q, tenantID, NewUser{Profile: profile}); err != nil {
			return err
		}
		for _, role := range roles {
			if err := q.AssignRole(ctx, dbgen.AssignRoleParams{TenantID: tenantID, UserID: user.ID, RoleID: role}); err != nil {
				return translate(err)
			}
		}
		return nil
	})
	if err != nil {
		return User{}, err
	}
	return user, nil
}

// Invitation is an invited user who has a link that still works.
type Invitation struct {
	UserID             pgtype.UUID
	Email, Name        string
	Roles              []string
	Created, ExpiresAt time.Time
}

// ListInvitations returns up to limit invitations after the user id after, in id
// order. The zero UUID starts at the beginning.
func ListInvitations(ctx context.Context, pool *pgxpool.Pool, tenantID string, after pgtype.UUID, limit int) ([]Invitation, error) {
	rows, err := dbgen.New(pool).ListInvitations(ctx, dbgen.ListInvitationsParams{TenantID: tenantID, Purpose: PurposeInvitation, After: after, MaxRows: int32(limit)})
	if err != nil {
		return nil, err
	}
	out := make([]Invitation, len(rows))
	for i, row := range rows {
		out[i] = Invitation{UserID: row.ID, Email: row.Email, Name: row.Name, Roles: row.Roles, Created: row.CreatedAt.Time, ExpiresAt: row.ExpiresAt.Time}
	}
	return out, nil
}

// RevokeInvitation ends the link of the user's invitation and drops the queued
// messages. The user stays invited. It returns ErrNotFound if the user has no
// invitation.
func RevokeInvitation(ctx context.Context, pool *pgxpool.Pool, tenantID string, userID pgtype.UUID) error {
	return pgx.BeginFunc(ctx, pool, func(tx pgx.Tx) error {
		q := dbgen.New(tx)
		if err := affected(q.DeleteSubjectOneTimeTokens(ctx, dbgen.DeleteSubjectOneTimeTokensParams{
			TenantID: tenantID, Subject: UUIDString(userID), Purposes: []string{PurposeInvitation},
		})); err != nil {
			return err
		}
		return q.DeleteUserLinkEmails(ctx, dbgen.DeleteUserLinkEmailsParams{TenantID: tenantID, UserID: userID})
	})
}

// UserByEmail returns the user of the tenant with the email address, or
// ErrNotFound.
func UserByEmail(ctx context.Context, pool *pgxpool.Pool, tenantID, address string) (User, error) {
	email, err := identity.Email(address)
	if err != nil {
		return User{}, ErrNotFound
	}
	row, err := dbgen.New(pool).UserByEmail(ctx, dbgen.UserByEmailParams{TenantID: tenantID, Email: text(email)})
	if err != nil {
		return User{}, translate(err)
	}
	return toUser(row)
}

// SetPassword replaces the password of a user and ends the user's sessions, so
// that whoever held the old password is signed out. A user who is invited stays
// invited.
func SetPassword(ctx context.Context, pool *pgxpool.Pool, tenantID string, userID pgtype.UUID, secret string) error {
	return ChangePassword(ctx, pool, tenantID, userID, secret, pgtype.UUID{})
}

// ChangePassword is SetPassword for a user who changes their own password in a
// browser: the sign-in in the browser keep, and the sessions of clients that
// belong to it, stay open, and everything else ends. An invalid keep ends all
// sessions.
func ChangePassword(ctx context.Context, pool *pgxpool.Pool, tenantID string, userID pgtype.UUID, secret string, keep pgtype.UUID) error {
	return changePassword(ctx, pool, tenantID, userID, nil, secret, keep)
}

// ChangeOwnPassword is ChangePassword for a user who proved the old password:
// checked is the user as that proof read them. It returns ErrBadLogin if the
// sessions of the user ended since, as after a password reset: the old password
// does not replace a newer one.
func ChangeOwnPassword(ctx context.Context, pool *pgxpool.Pool, tenantID string, checked User, secret string, keep pgtype.UUID) error {
	return changePassword(ctx, pool, tenantID, checked.ID, &checked.SessionEpoch, secret, keep)
}

func changePassword(ctx context.Context, pool *pgxpool.Pool, tenantID string, userID pgtype.UUID, epoch *int64, secret string, keep pgtype.UUID) error {
	hash, err := hashPassword(ctx, tenantID, secret)
	if err != nil {
		return err
	}
	return pgx.BeginFunc(ctx, pool, func(tx pgx.Tx) error {
		q := dbgen.New(tx)
		if state, err := q.LockUser(ctx, dbgen.LockUserParams{TenantID: tenantID, ID: userID}); err != nil || state == stateDeleted {
			if err == nil || errors.Is(err, pgx.ErrNoRows) {
				return ErrNotFound
			}
			return err
		}
		if epoch != nil {
			// The row is locked, so no other change lands after this look.
			row, err := q.GetUser(ctx, dbgen.GetUserParams{TenantID: tenantID, ID: userID})
			if err != nil {
				return err
			}
			if row.SessionEpoch != *epoch {
				return ErrBadLogin
			}
		}
		if err := affected(q.SetUserPasswordHash(ctx, dbgen.SetUserPasswordHashParams{TenantID: tenantID, ID: userID, PasswordHash: text(hash)})); err != nil {
			return err
		}
		if err := onetime.Invalidate(ctx, q, tenantID, UUIDString(userID), PurposePasswordReset); err != nil {
			return err
		}
		if err := revokePersonalTokensOnPasswordChange(ctx, q, tenantID, userID); err != nil {
			return err
		}
		if keep.Valid {
			return endOtherSessions(ctx, q, tenantID, userID, keep)
		}
		return EndSessions(ctx, q, tenantID, userID)
	})
}

// GetUser returns a user of the tenant.
func GetUser(ctx context.Context, pool *pgxpool.Pool, tenantID string, id pgtype.UUID) (User, error) {
	row, err := dbgen.New(pool).GetUser(ctx, dbgen.GetUserParams{TenantID: tenantID, ID: id})
	if err != nil {
		return User{}, translate(err)
	}
	return toUser(row)
}

// UpdateUser replaces the profile of a user. A new email address ends the
// unused one-time tokens of the user, such as a verification or a reset link,
// and drops the queued messages, because they were sent to the old one.
func UpdateUser(ctx context.Context, pool *pgxpool.Pool, tenantID string, id pgtype.UUID, profile Profile) (User, error) {
	fields, err := profile.fields()
	if err != nil {
		return User{}, err
	}
	var row dbgen.User
	err = pgx.BeginFunc(ctx, pool, func(tx pgx.Tx) error {
		q := dbgen.New(tx)
		before, err := q.GetUserForUpdate(ctx, dbgen.GetUserForUpdateParams{TenantID: tenantID, ID: id})
		if err != nil {
			return err
		}
		if row, err = q.UpdateUser(ctx, dbgen.UpdateUserParams{
			TenantID: tenantID, ID: id,
			Email: fields.email, Username: fields.username, Name: fields.name, Metadata: fields.metadata,
		}); err != nil {
			return err
		}
		if before.Email != row.Email {
			// Mails with a link that wait for the old address are not sent
			// either. Security notices stay: they say what happened, and
			// dropping one would hide a change from its owner.
			if err := q.DeleteUserLinkEmails(ctx, dbgen.DeleteUserLinkEmailsParams{TenantID: tenantID, UserID: id}); err != nil {
				return err
			}
			return onetime.Invalidate(ctx, q, tenantID, UUIDString(id))
		}
		return nil
	})
	if err != nil {
		return User{}, translate(err)
	}
	return toUser(row)
}

// ErrNoEmail reports that the user has no email address to verify.
var ErrNoEmail = errors.New("the user has no email address")

// MarkEmailVerified states that the email address of a user is verified, without
// a message to it. It returns ErrNoEmail for a user without an address.
func MarkEmailVerified(ctx context.Context, pool *pgxpool.Pool, tenantID string, id pgtype.UUID) error {
	n, err := dbgen.New(pool).MarkEmailVerified(ctx, dbgen.MarkEmailVerifiedParams{TenantID: tenantID, ID: id})
	if err == nil && n == 0 {
		err = ErrNoEmail
	}
	return err
}

// EmailAddressHash is what a token holds of the address it was sent to, so that
// the token is bound to the address without storing it.
func EmailAddressHash(email string) []byte {
	sum := sha256.Sum256([]byte(email))
	return sum[:]
}

type profileFields struct {
	email, username pgtype.Text
	name            string
	metadata        []byte
}

// fields validates a profile and returns its stored form.
func (p Profile) fields() (profileFields, error) {
	var f profileFields
	if p.Email == "" && p.Username == "" {
		return f, fmt.Errorf("%w: an email or a username is required", ErrInvalid)
	}
	if p.Email != "" {
		email, err := identity.Email(p.Email)
		if err != nil {
			return f, fmt.Errorf("%w: %w", ErrInvalid, err)
		}
		f.email = text(email)
	}
	if p.Username != "" {
		username, err := identity.Username(p.Username)
		if err != nil {
			return f, fmt.Errorf("%w: %w", ErrInvalid, err)
		}
		f.username = text(username)
	}
	f.name = strings.TrimSpace(p.Name)
	if utf8.RuneCountInString(f.name) > maxName || strings.ContainsFunc(f.name, unicode.IsControl) {
		return f, fmt.Errorf("%w: the name has more than %d characters or contains control characters", ErrInvalid, maxName)
	}
	f.metadata = []byte("{}")
	if p.Metadata != nil {
		encoded, err := json.Marshal(p.Metadata)
		if err != nil || len(encoded) > maxMetadataBytes || hasNUL(p.Metadata) {
			return f, fmt.Errorf("%w: metadata must be JSON of at most %d bytes", ErrInvalid, maxMetadataBytes)
		}
		f.metadata = encoded
	}
	return f, nil
}

// hasNUL reports whether a key or a string of the JSON value holds a NUL byte,
// which a jsonb column cannot store.
func hasNUL(v any) bool {
	switch v := v.(type) {
	case string:
		return strings.Contains(v, "\x00")
	case []any:
		return slices.ContainsFunc(v, hasNUL)
	case map[string]any:
		for k, e := range v {
			if strings.Contains(k, "\x00") || hasNUL(e) {
				return true
			}
		}
	}
	return false
}

func text(s string) pgtype.Text { return pgtype.Text{String: s, Valid: true} }

func toUser(row dbgen.User) (User, error) {
	u := User{
		ID: row.ID, State: row.State, EmailVerified: row.EmailVerified,
		SessionEpoch: row.SessionEpoch,
		ExternalID:   row.ExternalID.String, CreatedAt: row.CreatedAt.Time, UpdatedAt: row.UpdatedAt.Time,
		Profile: Profile{Email: row.Email.String, Username: row.Username.String, Name: row.Name},
	}
	if err := json.Unmarshal(row.Metadata, &u.Metadata); err != nil {
		return User{}, fmt.Errorf("stored metadata: %w", err)
	}
	return u, nil
}

// translate turns database errors the caller can act on into package errors.
func translate(err error) error {
	var pgErr *pgconn.PgError
	switch {
	case errors.Is(err, pgx.ErrNoRows):
		return ErrNotFound
	case !errors.As(err, &pgErr):
		return err
	case pgErr.Code == "23505": // unique_violation
		return ErrIdentifierTaken
	case pgErr.Code == "23503": // foreign_key_violation: no such tenant
		return ErrNotFound
	}
	return err
}
