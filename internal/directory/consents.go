package directory

import (
	"context"
	"errors"
	"slices"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/tugrahq/tugra/internal/db/dbgen"
)

// Consent is what a user granted to a client that requires consent.
type Consent struct {
	ClientID, ClientName string
	Scopes               []string
	Granted, Updated     time.Time
}

// ConsentCovers reports whether a grant of granted covers a request for
// requested. A grant covers no empty request: there is nothing to have agreed
// to.
func ConsentCovers(granted, requested []string) bool {
	if len(requested) == 0 {
		return false
	}
	return !slices.ContainsFunc(requested, func(s string) bool { return !slices.Contains(granted, s) })
}

// ConsentedScopes returns the scopes that the user granted to the client, none
// without a grant.
func ConsentedScopes(ctx context.Context, pool *pgxpool.Pool, tenantID string, user pgtype.UUID, clientID string) ([]string, error) {
	scopes, err := dbgen.New(pool).ConsentScopes(ctx, dbgen.ConsentScopesParams{TenantID: tenantID, UserID: user, ClientID: clientID})
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	return scopes, err
}

// GrantConsent records that the user agreed to the scopes for the client. The
// scopes that were granted before stay.
func GrantConsent(ctx context.Context, pool *pgxpool.Pool, tenantID string, user pgtype.UUID, clientID string, scopes []string) error {
	return dbgen.New(pool).GrantConsent(ctx, dbgen.GrantConsentParams{TenantID: tenantID, UserID: user, ClientID: clientID, Scopes: slices.Concat([]string{}, scopes)})
}

// ListConsents returns the grants of a user, by client.
func ListConsents(ctx context.Context, pool *pgxpool.Pool, tenantID string, user pgtype.UUID) ([]Consent, error) {
	rows, err := dbgen.New(pool).ListConsents(ctx, dbgen.ListConsentsParams{TenantID: tenantID, UserID: user})
	if err != nil {
		return nil, err
	}
	out := make([]Consent, len(rows))
	for i, r := range rows {
		out[i] = Consent{ClientID: r.ClientID, ClientName: r.ClientName, Scopes: r.Scopes, Granted: r.CreatedAt.Time, Updated: r.UpdatedAt.Time}
	}
	return out, nil
}

// RevokeConsent removes the grant of the user for the client and ends the
// sessions of the user at that client, which stops their refresh tokens. It
// returns ErrNotFound without a grant.
func RevokeConsent(ctx context.Context, pool *pgxpool.Pool, tenantID string, user pgtype.UUID, clientID string) error {
	// An id that no client can have does not reach the database.
	if !roleID.MatchString(clientID) {
		return ErrNotFound
	}
	return pgx.BeginFunc(ctx, pool, func(tx pgx.Tx) error {
		q := dbgen.New(tx)
		// The grant goes first: it waits for a session that is being started
		// on it, which the next statement then sees.
		n, err := q.DeleteConsent(ctx, dbgen.DeleteConsentParams{TenantID: tenantID, UserID: user, ClientID: clientID})
		if err != nil {
			return err
		}
		if n == 0 {
			return ErrNotFound
		}
		return q.EndUserClientSessions(ctx, dbgen.EndUserClientSessionsParams{TenantID: tenantID, UserID: user, ClientID: clientID})
	})
}
