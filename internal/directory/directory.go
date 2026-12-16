// Package directory manages tenants and the accounts in them.
package directory

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/tugrahq/tugra/internal/db/dbgen"
	"github.com/tugrahq/tugra/internal/identity"
	"github.com/tugrahq/tugra/internal/password"
)

const (
	// SystemTenant is the reserved tenant of system administrators.
	SystemTenant = "system"

	minAdminPassword = 12
)

var (
	// ErrLastAdmin reports a change that would leave no active system administrator.
	ErrLastAdmin = errors.New("the last active system administrator cannot be removed or suspended")
	// ErrNotFound reports a user that does not exist in the tenant.
	ErrNotFound = errors.New("user not found")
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
	return dbgen.New(pool).CreateTenant(ctx, dbgen.CreateTenantParams{ID: id, Name: name})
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
		if admin == (Admin{}) {
			logger.Warn("there is no system administrator; set TUGRA_ADMIN_EMAIL or TUGRA_ADMIN_USERNAME, and TUGRA_ADMIN_PASSWORD")
			return nil
		}
		user, err := admin.user()
		if err != nil {
			return fmt.Errorf("initial administrator: %w", err)
		}
		if err := q.CreateUser(ctx, user); err != nil {
			return err
		}
		logger.Info("initial administrator created")
		return nil
	})
}

func (a Admin) user() (dbgen.CreateUserParams, error) {
	u := dbgen.CreateUserParams{TenantID: SystemTenant}
	if a.Email == "" && a.Username == "" {
		return u, errors.New("TUGRA_ADMIN_EMAIL or TUGRA_ADMIN_USERNAME is required")
	}
	if utf8.RuneCountInString(a.Password) < minAdminPassword {
		return u, fmt.Errorf("TUGRA_ADMIN_PASSWORD must have at least %d characters", minAdminPassword)
	}
	if a.Email != "" {
		email, err := identity.Email(a.Email)
		if err != nil {
			return u, err
		}
		u.Email = pgtype.Text{String: email, Valid: true}
	}
	if a.Username != "" {
		username, err := identity.Username(a.Username)
		if err != nil {
			return u, err
		}
		u.Username = pgtype.Text{String: username, Valid: true}
	}
	u.PasswordHash = pgtype.Text{String: password.Hash(a.Password), Valid: true}
	return u, nil
}

// SetState changes the lifecycle state of a user.
func SetState(ctx context.Context, pool *pgxpool.Pool, tenantID string, userID pgtype.UUID, state string) error {
	return pgx.BeginFunc(ctx, pool, func(tx pgx.Tx) error {
		q := dbgen.New(tx)
		if tenantID == SystemTenant && state != "active" {
			// Locking every active administrator serializes concurrent changes.
			active, err := q.LockActiveUsers(ctx, SystemTenant)
			if err != nil {
				return err
			}
			if len(active) == 1 && slices.Contains(active, userID) {
				return ErrLastAdmin
			}
		}
		changed, err := q.SetUserState(ctx, dbgen.SetUserStateParams{TenantID: tenantID, ID: userID, State: state})
		if err == nil && changed == 0 {
			return ErrNotFound
		}
		return err
	})
}
