package directory

import (
	"context"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/tugrahq/tugra/internal/db/dbgen"
)

// MFAPolicy says whether the users of a tenant need a second factor.
type MFAPolicy string

// The policies. A user who has a confirmed factor is always asked for it,
// whatever the policy says.
const (
	// MFAOff offers no second factor: users cannot set one up.
	MFAOff MFAPolicy = "off"
	// MFAOptional lets users set up a factor.
	MFAOptional MFAPolicy = "optional"
	// MFARequired lets nobody sign in without a factor. A user who has none
	// can only set one up.
	MFARequired MFAPolicy = "required"
)

// PurposeMFAChallenge is the purpose of the one-time token that a sign-in
// leaves for the second step. EndSessions ends it.
const PurposeMFAChallenge = "mfa_challenge"

// PurposeMFAStep is the purpose of the one-time token that a sign-in in the
// browser leaves for the second step. EndSessions ends it.
const PurposeMFAStep = "mfa_step"

// PurposePanelMFA is the purpose of the one-time token that a sign-in to the
// admin panel leaves for the second step. EndSessions ends it.
const PurposePanelMFA = "panel_mfa"

// GetMFAPolicy returns the policy of the tenant. The system realm has its own.
func GetMFAPolicy(ctx context.Context, pool *pgxpool.Pool, tenantID string) (MFAPolicy, error) {
	policy, err := dbgen.New(pool).TenantMFAPolicy(ctx, tenantID)
	if err != nil {
		return "", translate(err)
	}
	return MFAPolicy(policy), nil
}
