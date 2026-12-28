package signin

import (
	"context"

	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/tugrahq/tugra/internal/directory"
	"github.com/tugrahq/tugra/internal/passkey"
	"github.com/tugrahq/tugra/internal/totp"
)

// SecondStep says what a user has to do besides the password. Every path that
// takes a password asks NextStep for it, so that all of them apply the same
// rules. The zero value says that the password is enough.
type SecondStep struct {
	// Code says that the user has an authenticator app: a code of it, or a
	// recovery code, answers the step.
	Code bool
	// Passkey says that the user has a passkey, which answers the step too.
	Passkey bool
	// Enrol says that the user has no factor and the tenant requires one.
	Enrol bool
}

// Verify reports whether the user has a factor to prove.
func (s SecondStep) Verify() bool { return s.Code || s.Passkey }

// Needed reports whether the password alone is not enough.
func (s SecondStep) Needed() bool { return s.Verify() || s.Enrol }

// NextStep is the second step of the user of tenant: the factors that the user
// has, whatever the policy says, and otherwise the set-up of one if the policy
// requires it. passkeys may be nil: the installation has none, or the first step
// was a passkey, which does not answer for another one.
func NextStep(ctx context.Context, pool *pgxpool.Pool, factors *totp.Store, passkeys *passkey.Store, tenant string, user pgtype.UUID) (SecondStep, error) {
	var step SecondStep
	var err error
	if step.Code, err = factors.Confirmed(ctx, tenant, user); err != nil {
		return SecondStep{}, err
	}
	if passkeys != nil {
		n, err := passkeys.Count(ctx, tenant, user)
		if err != nil {
			return SecondStep{}, err
		}
		step.Passkey = n > 0
	}
	if step.Verify() {
		return step, nil
	}
	policy, err := directory.GetMFAPolicy(ctx, pool, tenant)
	if err != nil {
		return SecondStep{}, err
	}
	step.Enrol = policy == directory.MFARequired
	return step, nil
}
