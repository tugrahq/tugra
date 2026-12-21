package directory

import (
	"context"
	"errors"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/tugrahq/tugra/internal/db/dbgen"
)

// ErrManaged reports a change to an object that the configuration file owns,
// or to one that an object of the file refers to.
var ErrManaged = errors.New("managed by configuration")

// The kinds of objects the configuration file can own.
const (
	KindTenant     = "tenant"
	KindPermission = "permission"
	KindRole       = "role"
	KindClient     = "client"
	// KindSettings is the settings block of the system realm. The file owns
	// it as a whole. The settings of a tenant are owned with the tenant.
	KindSettings = "settings"
)

// mutate runs fn in a transaction for a change to one object. The change is
// refused if the file owns the object, and it cannot run while the file is
// being applied, because applying holds the exclusive side of the same lock.
// Objects that were removed from the file are not owned any more.
func mutate(ctx context.Context, pool *pgxpool.Pool, tenantID, kind, id string, fn func(*dbgen.Queries) error) error {
	return pgx.BeginFunc(ctx, pool, func(tx pgx.Tx) error {
		return guarded(ctx, dbgen.New(tx), tenantID, kind, id, fn)
	})
}

func guarded(ctx context.Context, q *dbgen.Queries, tenantID, kind, id string, fn func(*dbgen.Queries) error) error {
	if err := q.LockConfigShared(ctx); err != nil {
		return err
	}
	owned, err := q.IsConfigOwned(ctx, dbgen.IsConfigOwnedParams{TenantID: tenantID, Kind: kind, ID: id})
	if err != nil {
		return err
	}
	if owned {
		return ErrManaged
	}
	return fn(q)
}

// notReferenced fails if an object of the file refers to the permission or the
// role: deleting it would change what the file defines.
func notReferenced(ctx context.Context, q *dbgen.Queries, tenantID, kind, id string) error {
	var held bool
	var err error
	switch kind {
	case KindPermission:
		held, err = q.PermissionHeldByOwnedRole(ctx, dbgen.PermissionHeldByOwnedRoleParams{TenantID: tenantID, Permission: id})
	case KindRole:
		held, err = q.RoleHeldByOwnedClient(ctx, dbgen.RoleHeldByOwnedClientParams{TenantID: tenantID, RoleID: id})
	}
	if err == nil && held {
		return ErrManaged
	}
	return err
}

// Owned reports which of the objects of one kind in a tenant the configuration
// file owns now, so that a reader knows before a change fails with ErrManaged.
// For KindTenant the tenant ids are in ids and tenantID is ignored. Objects
// that left the file are not owned.
func Owned(ctx context.Context, pool *pgxpool.Pool, tenantID, kind string, ids []string) (map[string]bool, error) {
	q := dbgen.New(pool)
	var owned []string
	var err error
	if kind == KindTenant {
		owned, err = q.OwnedConfigTenants(ctx, ids)
	} else {
		owned, err = q.OwnedConfigIDs(ctx, dbgen.OwnedConfigIDsParams{TenantID: tenantID, Kind: kind, Ids: ids})
	}
	out := make(map[string]bool, len(owned))
	for _, id := range owned {
		out[id] = true
	}
	return out, err
}

// SettingsOwned reports whether the configuration file owns the settings of the
// tenant: with the tenant, or for the system realm on their own.
func SettingsOwned(ctx context.Context, pool *pgxpool.Pool, tenantID string) (bool, error) {
	kind := KindTenant
	if tenantID == SystemTenant {
		kind = KindSettings
	}
	return dbgen.New(pool).IsConfigOwned(ctx, dbgen.IsConfigOwnedParams{TenantID: tenantID, Kind: kind, ID: tenantID})
}
