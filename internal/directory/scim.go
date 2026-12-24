package directory

import (
	"context"
	"fmt"
	"math"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/tugrahq/tugra/internal/db/dbgen"
	"github.com/tugrahq/tugra/internal/onetime"
)

// MaxExternalID is the longest external id, in bytes.
const MaxExternalID = 255

// SCIMFilter narrows a list of users. A field that is nil does not narrow. All
// that are set must hold. The values are in the stored form: the email address
// and the username in lower case.
type SCIMFilter struct {
	ID *pgtype.UUID
	// UserName is the username of a user who has one, else the email address.
	UserName, ExternalID, Email *string
	// Active is true for every user who is not suspended.
	Active *bool
}

func (f SCIMFilter) text(s *string) pgtype.Text {
	if s == nil {
		return pgtype.Text{}
	}
	return text(*s)
}

// ListSCIMUsers returns the users that match the filter, oldest first, skipping
// skip of them and returning at most limit, and how many match in all.
func ListSCIMUsers(ctx context.Context, pool *pgxpool.Pool, tenantID string, f SCIMFilter, skip int64, limit int) ([]User, int64, error) {
	var id pgtype.UUID
	if f.ID != nil {
		id = *f.ID
	}
	var active pgtype.Bool
	if f.Active != nil {
		active = pgtype.Bool{Bool: *f.Active, Valid: true}
	}
	maxRows := int32(0)
	if limit > 0 && limit <= math.MaxInt32 {
		maxRows = int32(limit)
	} else if limit > math.MaxInt32 {
		maxRows = math.MaxInt32
	}
	var (
		rows  []dbgen.User
		total int64
	)
	// One snapshot, so that the page and the total belong together.
	err := pgx.BeginTxFunc(ctx, pool, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		q := dbgen.New(tx)
		var err error
		total, err = q.CountSCIMUsers(ctx, dbgen.CountSCIMUsersParams{
			TenantID: tenantID, ID: id, UserName: f.text(f.UserName), ExternalID: f.text(f.ExternalID), Email: f.text(f.Email), Active: active,
		})
		if err != nil || limit <= 0 {
			return err
		}
		rows, err = q.ListSCIMUsers(ctx, dbgen.ListSCIMUsersParams{
			TenantID: tenantID, ID: id, UserName: f.text(f.UserName), ExternalID: f.text(f.ExternalID), Email: f.text(f.Email), Active: active,
			Skip: skip, MaxRows: maxRows,
		})
		return err
	})
	if err != nil {
		return nil, 0, err
	}
	out := make([]User, len(rows))
	for i, row := range rows {
		if out[i], err = toUser(row); err != nil {
			return nil, 0, err
		}
	}
	return out, total, nil
}

// ValidExternalID checks an external id: text without control characters.
func ValidExternalID(s string) error {
	if s == "" || len(s) > MaxExternalID || !utf8.ValidString(s) || strings.ContainsFunc(s, unicode.IsControl) {
		return fmt.Errorf("%w: externalId is text of 1 to %d bytes without control characters", ErrInvalid, MaxExternalID)
	}
	return nil
}

func externalText(s string) (pgtype.Text, error) {
	if s == "" {
		return pgtype.Text{}, nil
	}
	if err := ValidExternalID(s); err != nil {
		return pgtype.Text{}, err
	}
	return text(s), nil
}

// CreateSCIMUser adds a user that an identity source provisions. The user has
// no password: an active one is invited, an inactive one is suspended.
func CreateSCIMUser(ctx context.Context, pool *pgxpool.Pool, tenantID string, profile Profile, externalID string, active bool) (User, error) {
	fields, err := profile.fields()
	if err != nil {
		return User{}, err
	}
	external, err := externalText(externalID)
	if err != nil {
		return User{}, err
	}
	state := stateInvited
	if !active {
		state = stateSuspended
	}
	row, err := dbgen.New(pool).CreateSCIMUser(ctx, dbgen.CreateSCIMUserParams{
		TenantID: tenantID, Email: fields.email, Username: fields.username, Name: fields.name, ExternalID: external, State: state,
	})
	if err != nil {
		return User{}, translate(err)
	}
	return toUser(row)
}

// SCIMChange says what UpdateSCIMUser changed.
type SCIMChange struct {
	// Before is the user as it was.
	Before, After User
	// EmailChanged says that the address is another one.
	EmailChanged bool
}

// UpdateSCIMUser replaces the profile and the external id of a user, and makes
// the user active or suspended, in one transaction. The metadata stays. A new
// email address ends the unused one-time tokens of the user, like UpdateUser. A
// suspension ends the sessions, like SetState. A user who is made active again
// is active if they can sign in and invited if they cannot.
func UpdateSCIMUser(ctx context.Context, pool *pgxpool.Pool, tenantID string, id pgtype.UUID, profile Profile, externalID string, active bool) (SCIMChange, error) {
	fields, err := profile.fields()
	if err != nil {
		return SCIMChange{}, err
	}
	external, err := externalText(externalID)
	if err != nil {
		return SCIMChange{}, err
	}
	var change SCIMChange
	err = pgx.BeginFunc(ctx, pool, func(tx pgx.Tx) error {
		q := dbgen.New(tx)
		before, err := q.GetUserForUpdate(ctx, dbgen.GetUserForUpdateParams{TenantID: tenantID, ID: id})
		if err != nil {
			return err
		}
		if before.State == stateDeleted {
			return pgx.ErrNoRows
		}
		row, err := q.UpdateSCIMUser(ctx, dbgen.UpdateSCIMUserParams{
			TenantID: tenantID, ID: id, Email: fields.email, Username: fields.username, Name: fields.name, ExternalID: external,
		})
		if err != nil {
			return err
		}
		if change.Before, err = toUser(before); err != nil {
			return err
		}
		if change.EmailChanged = before.Email != row.Email; change.EmailChanged {
			// Mails with a link that wait for the old address are not sent.
			if err := q.DeleteUserLinkEmails(ctx, dbgen.DeleteUserLinkEmailsParams{TenantID: tenantID, UserID: id}); err != nil {
				return err
			}
			if err := onetime.Invalidate(ctx, q, tenantID, UUIDString(id)); err != nil {
				return err
			}
		}
		switch {
		case !active && before.State != stateSuspended:
			err = changeState(ctx, q, tenantID, id, stateSuspended)
			row.State = stateSuspended
		case active && before.State == stateSuspended:
			var signIn pgtype.Bool
			if signIn, err = q.UserCanSignIn(ctx, dbgen.UserCanSignInParams{TenantID: tenantID, ID: id}); err != nil {
				return err
			}
			row.State = stateInvited
			if signIn.Bool {
				row.State = stateActive
			}
			err = changeState(ctx, q, tenantID, id, row.State)
		}
		if err != nil {
			return err
		}
		change.After, err = toUser(row)
		return err
	})
	if err != nil {
		return SCIMChange{}, translate(err)
	}
	return change, nil
}
