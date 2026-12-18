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
func (u User) Subject() string { return UUIDString(u.ID) }

// UUIDString formats a uuid.
func UUIDString(id pgtype.UUID) string {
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

// endSessions ends every open session of the user, in the browser and of the
// clients.
func endSessions(ctx context.Context, q *dbgen.Queries, tenantID string, userID pgtype.UUID) error {
	if err := q.EndUserSSOSessions(ctx, dbgen.EndUserSSOSessionsParams{TenantID: tenantID, UserID: userID}); err != nil {
		return err
	}
	return q.EndUserSessions(ctx, dbgen.EndUserSessionsParams{TenantID: tenantID, UserID: userID})
}

// SessionOpen reports whether the session exists and has not ended.
func SessionOpen(ctx context.Context, pool *pgxpool.Pool, tenantID, sessionID string) (bool, error) {
	var id pgtype.UUID
	if err := id.Scan(sessionID); err != nil {
		return false, nil
	}
	return dbgen.New(pool).SessionOpen(ctx, dbgen.SessionOpenParams{TenantID: tenantID, ID: id})
}

// OpenSession is a session that has not ended.
type OpenSession struct {
	UserID   pgtype.UUID
	ClientID string
	// Scopes are the scopes of the sign-in; empty for a session of the direct API.
	Scopes []string
}

// GetOpenSession returns the session, or ErrNotFound if there is none, it has
// ended, or the sign-in in the browser that it belongs to has ended.
func GetOpenSession(ctx context.Context, pool *pgxpool.Pool, tenantID, sessionID string) (OpenSession, error) {
	var id pgtype.UUID
	if err := id.Scan(sessionID); err != nil {
		return OpenSession{}, ErrNotFound
	}
	row, err := dbgen.New(pool).GetOpenSession(ctx, dbgen.GetOpenSessionParams{TenantID: tenantID, ID: id})
	if err != nil {
		return OpenSession{}, translate(err)
	}
	return OpenSession{UserID: row.UserID, ClientID: row.ClientID, Scopes: row.Scopes}, nil
}

// SessionLink says who a session belongs to and which sign-in in a browser it
// came from, whether or not it has ended.
type SessionLink struct {
	UserID   pgtype.UUID
	ClientID string
	// SSOSessionID is invalid for a session of the direct API.
	SSOSessionID pgtype.UUID
}

// GetSessionLink returns the session in any state, or ErrNotFound if there is
// none, which includes a session that was deleted after it ended.
func GetSessionLink(ctx context.Context, pool *pgxpool.Pool, tenantID, sessionID string) (SessionLink, error) {
	var id pgtype.UUID
	if err := id.Scan(sessionID); err != nil {
		return SessionLink{}, ErrNotFound
	}
	row, err := dbgen.New(pool).GetSessionLink(ctx, dbgen.GetSessionLinkParams{TenantID: tenantID, ID: id})
	if err != nil {
		return SessionLink{}, translate(err)
	}
	return SessionLink{UserID: row.UserID, ClientID: row.ClientID, SSOSessionID: row.SsoSessionID}, nil
}
