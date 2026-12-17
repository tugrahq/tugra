package directory

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"

	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/tugrahq/tugra/internal/db/dbgen"
	"github.com/tugrahq/tugra/internal/identity"
	"github.com/tugrahq/tugra/internal/password"
)

// ErrBadLogin covers every reason a user fails to sign in.
var ErrBadLogin = errors.New("invalid login or password")

// Subject is the user id as it appears in tokens.
func (u User) Subject() string { return uuidString(u.ID) }

func uuidString(id pgtype.UUID) string {
	b := id.Bytes
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}

// A password check costs the same whether the account exists or not, so that
// response times do not tell the two apart.
var decoyHash = sync.OnceValue(func() string {
	hash, _ := password.Hash(context.Background(), "decoy") // fails only when the context ends
	return hash
})

// AuthenticateUser returns the active user whose email address or username is
// login, if the password is right. Invited, suspended and deleted users cannot
// sign in.
func AuthenticateUser(ctx context.Context, pool *pgxpool.Pool, tenantID, login, secret string) (User, error) {
	row, err := findByLogin(ctx, dbgen.New(pool), tenantID, login)
	if err != nil && !errors.Is(err, ErrNotFound) {
		return User{}, err
	}
	hash := decoyHash()
	usable := err == nil && row.State == stateActive && row.PasswordHash.Valid
	if usable {
		hash = row.PasswordHash.String
	}
	ok, err := password.Verify(ctx, hash, secret)
	if err != nil {
		return User{}, err
	}
	if !usable || !ok {
		return User{}, ErrBadLogin
	}
	return toUser(row)
}

// findByLogin looks a user up by email address, or by username when login has no "@".
func findByLogin(ctx context.Context, q *dbgen.Queries, tenantID, login string) (dbgen.User, error) {
	var row dbgen.User
	var err error
	if strings.Contains(login, "@") {
		email, invalid := identity.Email(login)
		if invalid != nil {
			return row, ErrNotFound
		}
		row, err = q.UserByEmail(ctx, dbgen.UserByEmailParams{TenantID: tenantID, Email: text(email)})
	} else {
		username, invalid := identity.Username(login)
		if invalid != nil {
			return row, ErrNotFound
		}
		row, err = q.UserByUsername(ctx, dbgen.UserByUsernameParams{TenantID: tenantID, Username: text(username)})
	}
	return row, translate(err)
}

// StartSession records a sign-in of the user through the client and returns the
// session id. It returns ErrNotFound unless the user is active.
func StartSession(ctx context.Context, pool *pgxpool.Pool, tenantID string, userID pgtype.UUID, clientID string) (string, error) {
	id, err := dbgen.New(pool).StartSession(ctx, dbgen.StartSessionParams{TenantID: tenantID, UserID: userID, ClientID: clientID})
	if err != nil {
		return "", translate(err)
	}
	return uuidString(id), nil
}

// endSessions ends every open session of the user.
func endSessions(ctx context.Context, q *dbgen.Queries, tenantID string, userID pgtype.UUID) error {
	return q.EndUserSessions(ctx, dbgen.EndUserSessionsParams{TenantID: tenantID, UserID: userID})
}
