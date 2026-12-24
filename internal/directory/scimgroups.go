package directory

import (
	"context"
	"errors"
	"fmt"
	"math"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/tugrahq/tugra/internal/db/dbgen"
)

// ErrNoMember reports a member of a group who is not a user of the tenant.
var ErrNoMember = errors.New("no such member")

// Group is a role as SCIM sees it: the members are the users who hold it.
type Group struct {
	ID, Name             string
	CreatedAt, UpdatedAt time.Time
	Members              []pgtype.UUID
}

// SCIMGroupFilter narrows a list of groups. A nil field does not.
type SCIMGroupFilter struct {
	ID, DisplayName *string
}

func (f SCIMGroupFilter) text(s *string) pgtype.Text {
	if s == nil {
		return pgtype.Text{}
	}
	return pgtype.Text{String: *s, Valid: true}
}

// GroupID derives the id of a role from the display name of a group: lower
// case letters and digits, with a hyphen for every run of other characters.
func GroupID(displayName string) (string, error) {
	var b strings.Builder
	dash := false
	for _, r := range strings.ToLower(displayName) {
		switch {
		case r >= 'a' && r <= 'z' || r >= '0' && r <= '9':
			if dash && b.Len() > 0 {
				b.WriteByte('-')
			}
			dash = false
			b.WriteRune(r)
		default:
			dash = true
		}
	}
	id := strings.TrimRight(b.String()[:min(b.Len(), 64)], "-")
	if id == "" {
		return "", fmt.Errorf("%w: displayName needs a letter of A to Z or a digit, from which the id of the role is made", ErrInvalid)
	}
	return id, nil
}

func groupOf(id, name string, created, updated time.Time) Group {
	return Group{ID: id, Name: name, CreatedAt: created, UpdatedAt: updated}
}

// ListSCIMGroups returns the groups of a tenant, skip of them skipped and at
// most limit, with their members, and how many match in all.
func ListSCIMGroups(ctx context.Context, pool *pgxpool.Pool, tenantID string, f SCIMGroupFilter, skip int64, limit int) ([]Group, int64, error) {
	var (
		out   []Group
		total int64
	)
	var maxRows int32
	switch {
	case limit > math.MaxInt32:
		maxRows = math.MaxInt32
	case limit > 0:
		maxRows = int32(limit)
	}
	err := pgx.BeginTxFunc(ctx, pool, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		q := dbgen.New(tx)
		var err error
		total, err = q.CountSCIMRoles(ctx, dbgen.CountSCIMRolesParams{TenantID: tenantID, RoleID: f.text(f.ID), DisplayName: f.text(f.DisplayName)})
		if err != nil || limit <= 0 {
			return err
		}
		rows, err := q.ListSCIMRoles(ctx, dbgen.ListSCIMRolesParams{
			TenantID: tenantID, RoleID: f.text(f.ID), DisplayName: f.text(f.DisplayName), Skip: skip, MaxRows: maxRows,
		})
		if err != nil {
			return err
		}
		ids := make([]string, len(rows))
		for i, r := range rows {
			out = append(out, groupOf(r.ID, r.Name, r.CreatedAt.Time, r.UpdatedAt.Time))
			ids[i] = r.ID
		}
		members, err := q.SCIMRoleMembers(ctx, dbgen.SCIMRoleMembersParams{TenantID: tenantID, RoleIds: ids})
		if err != nil {
			return err
		}
		at := make(map[string]int, len(out))
		for i, g := range out {
			at[g.ID] = i
		}
		for _, m := range members {
			g := &out[at[m.RoleID]]
			g.Members = append(g.Members, m.UserID)
		}
		return nil
	})
	return out, total, err
}

// GetSCIMGroup returns a role with its members.
func GetSCIMGroup(ctx context.Context, pool *pgxpool.Pool, tenantID, id string) (Group, error) {
	var g Group
	err := pgx.BeginTxFunc(ctx, pool, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		var err error
		g, err = readGroup(ctx, dbgen.New(tx), tenantID, id, false)
		return err
	})
	return g, err
}

func readGroup(ctx context.Context, q *dbgen.Queries, tenantID, id string, lock bool) (Group, error) {
	var (
		row dbgen.LockSCIMRoleRow
		err error
	)
	if lock {
		row, err = q.LockSCIMRole(ctx, dbgen.LockSCIMRoleParams{TenantID: tenantID, ID: id})
	} else {
		var r []dbgen.ListSCIMRolesRow
		r, err = q.ListSCIMRoles(ctx, dbgen.ListSCIMRolesParams{TenantID: tenantID, RoleID: pgtype.Text{String: id, Valid: true}, Skip: 0, MaxRows: 1})
		if err == nil && len(r) == 0 {
			err = pgx.ErrNoRows
		}
		if err == nil {
			row = dbgen.LockSCIMRoleRow(r[0])
		}
	}
	if err != nil {
		return Group{}, translate(err)
	}
	g := groupOf(row.ID, row.Name, row.CreatedAt.Time, row.UpdatedAt.Time)
	members, err := q.SCIMRoleMembers(ctx, dbgen.SCIMRoleMembersParams{TenantID: tenantID, RoleIds: []string{id}})
	if err != nil {
		return Group{}, err
	}
	for _, m := range members {
		g.Members = append(g.Members, m.UserID)
	}
	return g, nil
}

// CreateSCIMGroup adds a role without permissions, with its members.
func CreateSCIMGroup(ctx context.Context, pool *pgxpool.Pool, tenantID, id, name string, members []pgtype.UUID) (Group, error) {
	var g Group
	if err := ValidateRole(Role{ID: id, Name: name}); err != nil {
		return g, err
	}
	err := pgx.BeginFunc(ctx, pool, func(tx pgx.Tx) error {
		q := dbgen.New(tx)
		if err := q.CreateRole(ctx, dbgen.CreateRoleParams{TenantID: tenantID, ID: id, Name: name}); err != nil {
			return created(err)
		}
		if err := changeMembers(ctx, q, tenantID, id, members, nil); err != nil {
			return err
		}
		var err error
		g, err = readGroup(ctx, q, tenantID, id, true)
		return err
	})
	return g, err
}

// UpdateSCIMGroup renames a role if name is not its name, and gives the role to
// the users in add and takes it from those in remove. A rename of a role that
// the configuration file owns is ErrManaged; the members of such a role can
// change, as they can through the management API.
func UpdateSCIMGroup(ctx context.Context, pool *pgxpool.Pool, tenantID, id, name string, add, remove []pgtype.UUID) (before, after Group, err error) {
	if err = ValidateRole(Role{ID: id, Name: name}); err != nil {
		return
	}
	err = pgx.BeginFunc(ctx, pool, func(tx pgx.Tx) error {
		q := dbgen.New(tx)
		var err error
		if before, err = readGroup(ctx, q, tenantID, id, true); err != nil {
			return err
		}
		if before.Name != name {
			err = guarded(ctx, q, tenantID, KindRole, id, func(q *dbgen.Queries) error {
				return affected(q.UpdateRole(ctx, dbgen.UpdateRoleParams{TenantID: tenantID, ID: id, Name: name}))
			})
			if err != nil {
				return err
			}
		}
		if err := changeMembers(ctx, q, tenantID, id, add, remove); err != nil {
			return err
		}
		after, err = readGroup(ctx, q, tenantID, id, true)
		return err
	})
	return
}

// changeMembers gives the role to the users in add, who have to exist, and takes
// it from those in remove.
func changeMembers(ctx context.Context, q *dbgen.Queries, tenantID, roleID string, add, remove []pgtype.UUID) error {
	for _, u := range add {
		state, err := q.LockUser(ctx, dbgen.LockUserParams{TenantID: tenantID, ID: u})
		if errors.Is(err, pgx.ErrNoRows) || state == stateDeleted {
			return ErrNoMember
		}
		if err != nil {
			return err
		}
		if err := q.AssignRole(ctx, dbgen.AssignRoleParams{TenantID: tenantID, UserID: u, RoleID: roleID}); err != nil {
			return translate(err)
		}
	}
	for _, u := range remove {
		if _, err := q.RemoveRole(ctx, dbgen.RemoveRoleParams{TenantID: tenantID, UserID: u, RoleID: roleID}); err != nil {
			return err
		}
	}
	return nil
}
