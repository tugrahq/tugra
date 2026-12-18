package directory

import (
	"context"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/tugrahq/tugra/internal/db/dbgen"
)

// Limits of the refresh token lifetimes. The database checks them too.
const (
	minRefreshIdle = time.Minute
	maxRefreshMax  = 365 * 24 * time.Hour
)

// Settings are the settings of a tenant.
type Settings struct {
	// RefreshIdle is how long a refresh token stays valid without use. It is 14
	// days unless the tenant sets it.
	RefreshIdle time.Duration
	// RefreshMax is how long a session can be refreshed after sign-in, whatever
	// its use. It is 90 days unless the tenant sets it.
	RefreshMax time.Duration
	// SSOIdle is how long a single sign-on session in a browser stays valid
	// without use. It is 8 hours unless the tenant sets it.
	SSOIdle time.Duration
	// SSOMax is how long a single sign-on session lasts after sign-in, whatever
	// its use. It is 24 hours unless the tenant sets it.
	SSOMax time.Duration
}

// DefaultSettings are the settings of a tenant that sets none. They are also
// the defaults of the database.
var DefaultSettings = Settings{RefreshIdle: 14 * 24 * time.Hour, RefreshMax: 90 * 24 * time.Hour, SSOIdle: 8 * time.Hour, SSOMax: 24 * time.Hour}

// Validate checks the limits of the settings.
func (s Settings) Validate() error {
	if s.RefreshIdle < minRefreshIdle || s.RefreshMax < s.RefreshIdle || s.RefreshMax > maxRefreshMax ||
		s.RefreshIdle%time.Second != 0 || s.RefreshMax%time.Second != 0 {
		return fmt.Errorf("%w: the refresh token idle lifetime is at least a minute, the maximum is not shorter and at most 365 days, both in whole seconds", ErrInvalid)
	}
	if s.SSOIdle < minRefreshIdle || s.SSOMax < s.SSOIdle || s.SSOMax > maxRefreshMax ||
		s.SSOIdle%time.Second != 0 || s.SSOMax%time.Second != 0 {
		return fmt.Errorf("%w: the single sign-on idle lifetime is at least a minute, the maximum is not shorter and at most 365 days, both in whole seconds", ErrInvalid)
	}
	return nil
}

// GetSettings returns the settings of a tenant.
func GetSettings(ctx context.Context, pool *pgxpool.Pool, tenantID string) (Settings, error) {
	row, err := dbgen.New(pool).TenantSettings(ctx, tenantID)
	if err != nil {
		return Settings{}, translate(err)
	}
	return Settings{
		RefreshIdle: time.Duration(row.RefreshIdleSeconds) * time.Second,
		RefreshMax:  time.Duration(row.RefreshMaxSeconds) * time.Second,
		SSOIdle:     time.Duration(row.SsoIdleSeconds) * time.Second,
		SSOMax:      time.Duration(row.SsoMaxSeconds) * time.Second,
	}, nil
}

// UpdateSettings replaces the settings of a tenant.
func UpdateSettings(ctx context.Context, pool *pgxpool.Pool, tenantID string, s Settings) error {
	if err := s.Validate(); err != nil {
		return err
	}
	return mutate(ctx, pool, tenantID, KindTenant, tenantID, func(q *dbgen.Queries) error {
		return affected(q.UpdateTenantSettings(ctx, dbgen.UpdateTenantSettingsParams{
			ID: tenantID, RefreshIdleSeconds: int32(s.RefreshIdle / time.Second), RefreshMaxSeconds: int32(s.RefreshMax / time.Second),
			SsoIdleSeconds: int32(s.SSOIdle / time.Second), SsoMaxSeconds: int32(s.SSOMax / time.Second),
		}))
	})
}
