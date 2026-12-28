package directory

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/tugrahq/tugra/internal/db/dbgen"
)

// ErrExists reports a permission or role that the tenant already has.
var ErrExists = errors.New("already exists")

// ManagementPrefix starts the names of Tugra's own permissions.
const ManagementPrefix = "tugra:"

// ManagementPermissions are Tugra's own permissions, as listed in
// docs/architecture.md.
var ManagementPermissions = []string{
	"tugra:audit:read",
	"tugra:clients:read", "tugra:clients:write",
	"tugra:roles:read", "tugra:roles:write",
	"tugra:scim:read", "tugra:scim:write",
	"tugra:settings:read", "tugra:settings:write",
	"tugra:users:read", "tugra:users:write",
}

var (
	roleID     = regexp.MustCompile(RoleIDPattern)
	permission = regexp.MustCompile(PermissionPattern)
)

// Role groups permissions within a tenant.
type Role struct {
	ID, Name    string
	Permissions []string
}

// Access is what a user may do.
type Access struct {
	Roles, Permissions []string
}

// ValidatePermission checks the name of an application permission.
func ValidatePermission(name string) error {
	// "." and ".." are the two names that a path cannot carry: they are dot segments, which clients
	// and servers resolve before the request is routed, so such a permission could not be deleted.
	if !permission.MatchString(name) || strings.HasPrefix(name, ManagementPrefix) || name == "." || name == ".." {
		return fmt.Errorf("%w: permission %q: lower case letters, digits and _.:- without the reserved %q prefix, and not a dot segment", ErrInvalid, name, ManagementPrefix)
	}
	return nil
}

// ValidateRole checks the id of a role and the names of its permissions. A
// permission with the tugra: prefix has to be one of Tugra's own.
func ValidateRole(role Role) error {
	if !roleID.MatchString(role.ID) {
		return fmt.Errorf("%w: role id %q: 1 to 64 lower case letters, digits and inner _.-", ErrInvalid, role.ID)
	}
	if err := validRoleName(role.Name); err != nil {
		return err
	}
	for _, p := range role.Permissions {
		if strings.HasPrefix(p, ManagementPrefix) {
			if !slices.Contains(ManagementPermissions, p) {
				return fmt.Errorf("%w: %q is not a Tugra permission", ErrInvalid, p)
			}
		} else if err := ValidatePermission(p); err != nil {
			return err
		}
	}
	return nil
}

// validRoleName limits the name like the name of a client: a NUL byte cannot be
// stored, and the other control characters break the lists that show the name.
func validRoleName(name string) error {
	if utf8.RuneCountInString(name) > maxName || strings.ContainsFunc(name, unicode.IsControl) {
		return fmt.Errorf("%w: the name has more than %d characters or contains control characters", ErrInvalid, maxName)
	}
	return nil
}

// RolePermissions returns the permissions of a role.
func RolePermissions(ctx context.Context, pool *pgxpool.Pool, tenantID, roleID string) ([]string, error) {
	q := dbgen.New(pool)
	if _, err := q.GetRole(ctx, dbgen.GetRoleParams{TenantID: tenantID, ID: roleID}); err != nil {
		return nil, translate(err)
	}
	return q.RolePermissions(ctx, dbgen.RolePermissionsParams{TenantID: tenantID, RoleID: roleID})
}

// CreatePermission adds an application permission.
func CreatePermission(ctx context.Context, pool *pgxpool.Pool, tenantID, name string) error {
	if err := ValidatePermission(name); err != nil {
		return err
	}
	return created(dbgen.New(pool).CreatePermission(ctx, dbgen.CreatePermissionParams{TenantID: tenantID, Name: name}))
}

// DeletePermission removes a permission, also from the roles that hold it.
func DeletePermission(ctx context.Context, pool *pgxpool.Pool, tenantID, name string) error {
	return mutate(ctx, pool, tenantID, KindPermission, name, func(q *dbgen.Queries) error {
		if err := notReferenced(ctx, q, tenantID, KindPermission, name); err != nil {
			return err
		}
		return affected(q.DeletePermission(ctx, dbgen.DeletePermissionParams{TenantID: tenantID, Name: name}))
	})
}

// CreateRole adds a role.
func CreateRole(ctx context.Context, pool *pgxpool.Pool, tenantID string, role Role) error {
	if !roleID.MatchString(role.ID) {
		return fmt.Errorf("%w: role id %q: 1 to 64 lower case letters, digits and inner _.-", ErrInvalid, role.ID)
	}
	if err := validRoleName(role.Name); err != nil {
		return err
	}
	return pgx.BeginFunc(ctx, pool, func(tx pgx.Tx) error {
		q := dbgen.New(tx)
		err := q.CreateRole(ctx, dbgen.CreateRoleParams{TenantID: tenantID, ID: role.ID, Name: role.Name})
		if err != nil {
			return created(err)
		}
		return addPermissions(ctx, q, tenantID, role)
	})
}

// UpdateRole replaces the name and permissions of a role.
func UpdateRole(ctx context.Context, pool *pgxpool.Pool, tenantID string, role Role) error {
	if err := validRoleName(role.Name); err != nil {
		return err
	}
	return mutate(ctx, pool, tenantID, KindRole, role.ID, func(q *dbgen.Queries) error {
		if err := affected(q.UpdateRole(ctx, dbgen.UpdateRoleParams{TenantID: tenantID, ID: role.ID, Name: role.Name})); err != nil {
			return err
		}
		if err := q.ClearRolePermissions(ctx, dbgen.ClearRolePermissionsParams{TenantID: tenantID, RoleID: role.ID}); err != nil {
			return err
		}
		return addPermissions(ctx, q, tenantID, role)
	})
}

func addPermissions(ctx context.Context, q *dbgen.Queries, tenantID string, role Role) error {
	for _, p := range slices.Compact(slices.Sorted(slices.Values(role.Permissions))) {
		if strings.HasPrefix(p, ManagementPrefix) && !slices.Contains(ManagementPermissions, p) {
			return fmt.Errorf("%w: permission %q", ErrNotFound, p)
		}
		if !strings.HasPrefix(p, ManagementPrefix) {
			if err := ValidatePermission(p); err != nil {
				return err
			}
		}
		err := q.AddRolePermission(ctx, dbgen.AddRolePermissionParams{TenantID: tenantID, RoleID: role.ID, Permission: p})
		if err != nil {
			return fmt.Errorf("permission %q: %w", p, translate(err))
		}
	}
	return nil
}

// DeleteRole removes a role and its assignments.
func DeleteRole(ctx context.Context, pool *pgxpool.Pool, tenantID, id string) error {
	return mutate(ctx, pool, tenantID, KindRole, id, func(q *dbgen.Queries) error {
		if err := notReferenced(ctx, q, tenantID, KindRole, id); err != nil {
			return err
		}
		return affected(q.DeleteRole(ctx, dbgen.DeleteRoleParams{TenantID: tenantID, ID: id}))
	})
}

// AssignRole gives a user a role. Repeating it changes nothing.
func AssignRole(ctx context.Context, pool *pgxpool.Pool, tenantID string, userID pgtype.UUID, roleID string) error {
	return pgx.BeginFunc(ctx, pool, func(tx pgx.Tx) error {
		q := dbgen.New(tx)
		// The lock keeps the user from being deleted until the role is stored.
		state, err := q.LockUser(ctx, dbgen.LockUserParams{TenantID: tenantID, ID: userID})
		if errors.Is(err, pgx.ErrNoRows) || state == stateDeleted {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		err = q.AssignRole(ctx, dbgen.AssignRoleParams{TenantID: tenantID, UserID: userID, RoleID: roleID})
		if err != nil {
			return translate(err)
		}
		return nil
	})
}

// RemoveRole takes a role away from a user.
func RemoveRole(ctx context.Context, pool *pgxpool.Pool, tenantID string, userID pgtype.UUID, roleID string) error {
	return affected(dbgen.New(pool).RemoveRole(ctx, dbgen.RemoveRoleParams{TenantID: tenantID, UserID: userID, RoleID: roleID}))
}

// UserAccess returns the roles of a user and the permissions they add up to.
func UserAccess(ctx context.Context, pool *pgxpool.Pool, tenantID string, userID pgtype.UUID) (Access, error) {
	var access Access
	// One snapshot, so that roles and permissions always belong together.
	err := pgx.BeginTxFunc(ctx, pool, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		q := dbgen.New(tx)
		if _, err := q.GetUser(ctx, dbgen.GetUserParams{TenantID: tenantID, ID: userID}); err != nil {
			return translate(err)
		}
		var err error
		if access.Roles, err = q.UserRoles(ctx, dbgen.UserRolesParams{TenantID: tenantID, UserID: userID}); err != nil {
			return err
		}
		access.Permissions, err = q.UserPermissions(ctx, dbgen.UserPermissionsParams{TenantID: tenantID, UserID: userID})
		return err
	})
	return access, err
}

// created translates the error of an insert of a permission or role.
func created(err error) error {
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) && pgErr.Code == "23505" { // unique_violation
		return ErrExists
	}
	if err != nil {
		return translate(err)
	}
	return nil
}

// affected reports ErrNotFound when a statement matched no row.
func affected(rows int64, err error) error {
	if err == nil && rows == 0 {
		return ErrNotFound
	}
	return err
}

// TenantAdministrators returns the active users of the tenant who hold
// tugra:settings:write, and every active user of the system realm; at most 100.
func TenantAdministrators(ctx context.Context, pool *pgxpool.Pool, tenantID string) ([]pgtype.UUID, error) {
	return dbgen.New(pool).TenantAdministrators(ctx, tenantID)
}
