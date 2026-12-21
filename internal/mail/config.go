package mail

import (
	"context"
	"errors"
	"slices"

	"github.com/jackc/pgx/v5"

	"github.com/tugrahq/tugra/internal/db/dbgen"
)

// Define makes the settings of the tenant the ones of the configuration file
// and locks them, inside the transaction that applies the file. The settings
// must be valid. It returns created, claimed, updated, or nothing if they are
// as they were.
func (s *Store) Define(ctx context.Context, q *dbgen.Queries, tenant string, in Settings) (string, error) {
	in = in.Normalized()
	action := "created"
	old, err := q.LockSMTPSettings(ctx, tenant)
	switch {
	case err == nil:
		action = "claimed"
		if old.ConfigLocked {
			action = "updated"
			if s.same(tenant, dbgen.GetSMTPSettingsRow(old), in) {
				return "", nil
			}
		}
	case !errors.Is(err, pgx.ErrNoRows):
		return "", err
	}
	sealed := []byte{}
	if in.Password != "" {
		sealed = s.box.Seal([]byte(in.Password), use(tenant))
	}
	return action, q.SetSMTPSettings(ctx, params(tenant, in, sealed, true, true))
}

// same says whether the row holds in. A password that cannot be read is not the
// same, so the file replaces it.
func (s *Store) same(tenant string, row dbgen.GetSMTPSettingsRow, in Settings) bool {
	have := fromRow(row)
	if len(row.Password) > 0 {
		password, err := s.box.Open(row.Password, use(tenant))
		if err != nil {
			return false
		}
		have.Password = string(password)
	}
	return have.Host == in.Host && have.Port == in.Port && have.Security == in.Security && have.Username == in.Username &&
		have.Password == in.Password && have.From == in.From && have.FromName == in.FromName &&
		slices.Equal(have.AllowedSenderDomains, in.AllowedSenderDomains)
}
