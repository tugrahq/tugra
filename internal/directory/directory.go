// Package directory manages tenants and the accounts in them.
package directory

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/tugrahq/tugra/internal/db/dbgen"
	"github.com/tugrahq/tugra/internal/identity"
	"github.com/tugrahq/tugra/internal/onetime"
)

// SystemTenant is the reserved tenant of system administrators.
const SystemTenant = "system"

var (
	// ErrLastAdmin reports a change that would leave no active system administrator.
	ErrLastAdmin = errors.New("the last active system administrator cannot be removed or suspended")
	// ErrNotFound reports a tenant or a user of the tenant that does not exist.
	ErrNotFound = errors.New("not found")
)

// Admin describes the initial system administrator.
type Admin struct {
	Email, Username, Password string
}

// CreateTenant adds a tenant.
func CreateTenant(ctx context.Context, pool *pgxpool.Pool, id, name string) error {
	if err := identity.TenantID(id); err != nil {
		return err
	}
	if utf8.RuneCountInString(name) > maxName || strings.ContainsFunc(name, unicode.IsControl) {
		return fmt.Errorf("%w: tenant name: at most %d characters, no control characters", ErrInvalid, maxName)
	}
	return created(dbgen.New(pool).CreateTenant(ctx, dbgen.CreateTenantParams{ID: id, Name: name}))
}

// EnsureInitialAdmin creates the administrator unless the system realm already
// has an account, so later starts never overwrite it.
func EnsureInitialAdmin(ctx context.Context, pool *pgxpool.Pool, admin Admin, logger *slog.Logger) error {
	return pgx.BeginFunc(ctx, pool, func(tx pgx.Tx) error {
		q := dbgen.New(tx)
		if err := q.LockInitialAdmin(ctx); err != nil {
			return err
		}
		exists, err := q.HasUsers(ctx, SystemTenant)
		if err != nil || exists {
			return err
		}
		if admin != (Admin{}) && admin.Password == "" {
			return fmt.Errorf("%w: TUGRA_ADMIN_PASSWORD is required", ErrInvalid)
		}
		if admin == (Admin{}) {
			logger.Warn("there is no system administrator; set TUGRA_ADMIN_EMAIL or TUGRA_ADMIN_USERNAME, and TUGRA_ADMIN_PASSWORD")
			return nil
		}
		if _, err := insertUser(ctx, q, SystemTenant, admin.user()); err != nil {
			return fmt.Errorf("initial administrator (TUGRA_ADMIN_*): %w", err)
		}
		logger.Info("initial administrator created")
		return nil
	})
}

func (a Admin) user() NewUser {
	return NewUser{Profile: Profile{Email: a.Email, Username: a.Username}, Password: a.Password}
}

// SetState changes the lifecycle state of a user to active, suspended or
// deleted. Deleting removes the personal data and cannot be undone.
func SetState(ctx context.Context, pool *pgxpool.Pool, tenantID string, userID pgtype.UUID, state string) error {
	if state != stateActive && state != stateSuspended && state != stateDeleted {
		return fmt.Errorf("%w: unknown state %q", ErrInvalid, state)
	}
	return pgx.BeginFunc(ctx, pool, func(tx pgx.Tx) error {
		q := dbgen.New(tx)
		if tenantID == SystemTenant && state != stateActive {
			// Locking every active administrator serializes concurrent changes.
			active, err := q.LockActiveUsers(ctx, SystemTenant)
			if err != nil {
				return err
			}
			if len(active) == 1 && slices.Contains(active, userID) {
				return ErrLastAdmin
			}
		}
		current, err := q.LockUser(ctx, dbgen.LockUserParams{TenantID: tenantID, ID: userID})
		if errors.Is(err, pgx.ErrNoRows) || current == stateDeleted {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		return changeState(ctx, q, tenantID, userID, state)
	})
}

// changeState stores the state of a user whose row the caller has locked, and
// ends what the old state allowed.
func changeState(ctx context.Context, q *dbgen.Queries, tenantID string, userID pgtype.UUID, state string) error {
	// A change of the state ends an invitation: the user no longer accepts
	// it, or has another state.
	if err := onetime.Invalidate(ctx, q, tenantID, UUIDString(userID), PurposeInvitation); err != nil {
		return err
	}
	if state != stateActive {
		// Sessions end with the access that made them, and so do personal
		// access tokens.
		if err := EndSessions(ctx, q, tenantID, userID); err != nil {
			return err
		}
		if err := revokePersonalTokens(ctx, q, tenantID, userID); err != nil {
			return err
		}
		if err := q.DeleteUserEmails(ctx, dbgen.DeleteUserEmailsParams{TenantID: tenantID, UserID: userID}); err != nil {
			return err
		}
		if err := onetime.Invalidate(ctx, q, tenantID, UUIDString(userID), PurposePasswordReset); err != nil {
			return err
		}
		// A code and a text message that wait for a number are of no use to a
		// user who cannot use them.
		if err := q.DeleteUserSMS(ctx, dbgen.DeleteUserSMSParams{TenantID: tenantID, UserID: userID}); err != nil {
			return err
		}
		if _, err := q.DeletePhoneCode(ctx, dbgen.DeletePhoneCodeParams{TenantID: tenantID, UserID: userID}); err != nil {
			return err
		}
	}
	if state == stateDeleted {
		// A deleted user keeps no phone number.
		if _, err := q.DeleteUserPhone(ctx, dbgen.DeleteUserPhoneParams{TenantID: tenantID, UserID: userID}); err != nil {
			return err
		}
		if _, err := q.DeleteRecoveryCodes(ctx, dbgen.DeleteRecoveryCodesParams{TenantID: tenantID, UserID: userID}); err != nil {
			return err
		}
		if _, err := q.DeleteTOTPFactor(ctx, dbgen.DeleteTOTPFactorParams{TenantID: tenantID, UserID: userID}); err != nil {
			return err
		}
		if err := q.DeleteUserPasskeys(ctx, dbgen.DeleteUserPasskeysParams{TenantID: tenantID, UserID: userID}); err != nil {
			return err
		}
		// A deleted user keeps no link to a person's account at a provider.
		if err := q.DeleteUserIdentities(ctx, dbgen.DeleteUserIdentitiesParams{TenantID: tenantID, UserID: userID}); err != nil {
			return err
		}
		if err := q.DeleteUserConsents(ctx, dbgen.DeleteUserConsentsParams{TenantID: tenantID, UserID: userID}); err != nil {
			return err
		}
		if err := q.RemoveAllRoles(ctx, dbgen.RemoveAllRolesParams{TenantID: tenantID, UserID: userID}); err != nil {
			return err
		}
		if err := onetime.Invalidate(ctx, q, tenantID, UUIDString(userID)); err != nil {
			return err
		}
		if err := q.ClearUserLoginContext(ctx, dbgen.ClearUserLoginContextParams{TenantID: tenantID, UserID: userID}); err != nil {
			return err
		}
		return q.AnonymizeUser(ctx, dbgen.AnonymizeUserParams{TenantID: tenantID, ID: userID})
	}
	return q.SetUserState(ctx, dbgen.SetUserStateParams{TenantID: tenantID, ID: userID, State: state})
}
