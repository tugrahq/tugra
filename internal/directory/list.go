package directory

import (
	"context"

	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/tugrahq/tugra/internal/db/dbgen"
)

// Tenant is a tenant without its settings.
type Tenant struct{ ID, Name string }

// GetTenant returns a tenant.
func GetTenant(ctx context.Context, pool *pgxpool.Pool, id string) (Tenant, error) {
	row, err := dbgen.New(pool).GetTenant(ctx, id)
	if err != nil {
		return Tenant{}, translate(err)
	}
	return Tenant{ID: row.ID, Name: row.Name}, nil
}

// ListTenants returns up to limit tenants after the id after, in id order. The
// system realm is not listed.
func ListTenants(ctx context.Context, pool *pgxpool.Pool, after string, limit int) ([]Tenant, error) {
	rows, err := dbgen.New(pool).ListTenants(ctx, dbgen.ListTenantsParams{After: after, MaxRows: int32(limit)})
	if err != nil {
		return nil, err
	}
	out := make([]Tenant, len(rows))
	for i, row := range rows {
		out[i] = Tenant{ID: row.ID, Name: row.Name}
	}
	return out, nil
}

// ListUsers returns up to limit users after the user id after, in id order.
// Deleted users are not listed. The zero UUID starts at the beginning.
func ListUsers(ctx context.Context, pool *pgxpool.Pool, tenantID string, after pgtype.UUID, limit int) ([]User, error) {
	rows, err := dbgen.New(pool).ListUsers(ctx, dbgen.ListUsersParams{TenantID: tenantID, After: after, MaxRows: int32(limit)})
	if err != nil {
		return nil, err
	}
	out := make([]User, len(rows))
	for i, row := range rows {
		if out[i], err = toUser(row); err != nil {
			return nil, err
		}
	}
	return out, nil
}

// SearchUsers is ListUsers for the users whose email, username or name holds
// the text q, in any case. The text is compared as it is: % and _ are no
// wildcards.
func SearchUsers(ctx context.Context, pool *pgxpool.Pool, tenantID, q string, after pgtype.UUID, limit int) ([]User, error) {
	rows, err := dbgen.New(pool).SearchUsers(ctx, dbgen.SearchUsersParams{TenantID: tenantID, After: after, Q: q, MaxRows: int32(limit)})
	if err != nil {
		return nil, err
	}
	out := make([]User, len(rows))
	for i, row := range rows {
		if out[i], err = toUser(row); err != nil {
			return nil, err
		}
	}
	return out, nil
}

// GetRole returns a role with its permissions.
func GetRole(ctx context.Context, pool *pgxpool.Pool, tenantID, id string) (Role, error) {
	row, err := dbgen.New(pool).GetRole(ctx, dbgen.GetRoleParams{TenantID: tenantID, ID: id})
	if err != nil {
		return Role{}, translate(err)
	}
	permissions, err := RolePermissions(ctx, pool, tenantID, id)
	return Role{ID: row.ID, Name: row.Name, Permissions: permissions}, err
}

// ListRoles returns up to limit roles after the role id after, in id order.
func ListRoles(ctx context.Context, pool *pgxpool.Pool, tenantID, after string, limit int) ([]Role, error) {
	rows, err := dbgen.New(pool).ListRoles(ctx, dbgen.ListRolesParams{TenantID: tenantID, After: after, MaxRows: int32(limit)})
	if err != nil {
		return nil, err
	}
	out := make([]Role, len(rows))
	for i, row := range rows {
		out[i] = Role{ID: row.ID, Name: row.Name, Permissions: row.Permissions}
	}
	return out, nil
}

// ListPermissions returns up to limit application permissions after the name
// after, in name order.
func ListPermissions(ctx context.Context, pool *pgxpool.Pool, tenantID, after string, limit int) ([]string, error) {
	return dbgen.New(pool).ListPermissions(ctx, dbgen.ListPermissionsParams{TenantID: tenantID, After: after, MaxRows: int32(limit)})
}

// ListClients returns up to limit clients after the client id after, in id order.
func ListClients(ctx context.Context, pool *pgxpool.Pool, tenantID, after string, limit int) ([]Client, error) {
	rows, err := dbgen.New(pool).ListClients(ctx, dbgen.ListClientsParams{TenantID: tenantID, After: after, MaxRows: int32(limit)})
	if err != nil {
		return nil, err
	}
	out := make([]Client, len(rows))
	for i, row := range rows {
		out[i] = clientOf(row)
	}
	return out, nil
}

// LockManagement waits until no other management change of the tenant is
// running, and holds the tenant until the returned function is called. It
// serializes changes that depend on what they read, across all replicas.
func LockManagement(ctx context.Context, pool *pgxpool.Pool, tenantID string) (unlock func(), err error) {
	tx, err := pool.Begin(ctx)
	if err != nil {
		return nil, err
	}
	if err := dbgen.New(tx).LockManagement(ctx, tenantID); err != nil {
		_ = tx.Rollback(context.WithoutCancel(ctx))
		return nil, err
	}
	return func() { _ = tx.Rollback(context.WithoutCancel(ctx)) }, nil
}
