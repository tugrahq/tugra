package directory

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/tugrahq/tugra/internal/db/dbgen"
	"github.com/tugrahq/tugra/internal/identity"
	"github.com/tugrahq/tugra/internal/onetime"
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

// Decoy checks a password against a hash of no user and returns nil, so that a
// request for something that does not exist takes the time of one that does.
func Decoy(ctx context.Context, secret string) error {
	_, err := password.Verify(ctx, decoyHash(), secret)
	return err
}

// Admit says whether the password of the user that a login stands for may be
// checked. id is empty if the login is of no user. A user that is not admitted
// gets the answer, and takes the time, of a wrong password.
type Admit func(id string) (bool, error)

// Budget says whether the check of a login that is no account may use a hash:
// false if the budget for such checks is used up. The check is then not made.
type Budget func(ctx context.Context) (bool, error)

// AuthenticateUser returns the active user whose email address or username is
// login, if the password is right. Invited, suspended and deleted users cannot
// sign in.
func AuthenticateUser(ctx context.Context, pool *pgxpool.Pool, tenantID, login, secret string, admit Admit) (User, error) {
	return AuthenticateUserWithin(ctx, pool, tenantID, login, secret, admit, nil)
}

// AuthenticateUserWithin is AuthenticateUser with a budget for the checks of
// logins that are no account, for an unknown login, a user who cannot sign in
// and a user who is not admitted. Such a check hashes a decoy, in the share of
// the hash slots that is for them (password.Anonymous). When the budget is used
// up it takes the time of a hash without computing one, and the answer is the
// same, ErrBadLogin: a flood of them costs no CPU and tells nothing.
func AuthenticateUserWithin(ctx context.Context, pool *pgxpool.Pool, tenantID, login, secret string, admit Admit, budget Budget) (User, error) {
	row, err := findByLogin(ctx, dbgen.New(pool), tenantID, login)
	if err != nil && !errors.Is(err, ErrNotFound) {
		return User{}, err
	}
	hash := decoyHash()
	usable := err == nil && row.State == stateActive && row.PasswordHash.Valid
	if usable {
		hash = row.PasswordHash.String
	}
	if admit != nil {
		id := ""
		if err == nil {
			id = UUIDString(row.ID)
		}
		admitted, err := admit(id)
		if err != nil {
			return User{}, err
		}
		if !admitted {
			hash, usable = decoyHash(), false
		}
	}
	if !usable {
		if budget != nil {
			within, err := budget(ctx)
			if err != nil {
				return User{}, err
			}
			if !within {
				password.Pad(ctx)
				return User{}, ErrBadLogin
			}
		}
		ctx = password.Anonymous(ctx)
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

// LoginInfo says what a login stands for: the id of the user, empty if there is
// none, and whether that user is active and has a password of their own. A
// sign-in with an external directory (LDAP) uses it to decide where the
// password is checked.
func LoginInfo(ctx context.Context, pool *pgxpool.Pool, tenantID, login string) (id string, hasPassword bool, err error) {
	row, err := findByLogin(ctx, dbgen.New(pool), tenantID, login)
	if errors.Is(err, ErrNotFound) {
		return "", false, nil
	}
	if err != nil {
		return "", false, err
	}
	return UUIDString(row.ID), row.State == stateActive && row.PasswordHash.Valid, nil
}

// UserByLogin returns the user that a login stands for: an email address, or a
// username if it has no "@". It returns ErrNotFound if the tenant has none.
func UserByLogin(ctx context.Context, pool *pgxpool.Pool, tenantID, login string) (User, error) {
	row, err := findByLogin(ctx, dbgen.New(pool), tenantID, login)
	if err != nil {
		return User{}, err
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

// endPendingSignIns stops the sign-ins of the user that are under way: it counts
// the session epoch up and drops their second steps. The count comes first,
// because it takes the lock of the user that a sign-in waits for.
func endPendingSignIns(ctx context.Context, q *dbgen.Queries, tenantID string, userID pgtype.UUID) error {
	if err := q.BumpSessionEpoch(ctx, dbgen.BumpSessionEpochParams{TenantID: tenantID, ID: userID}); err != nil {
		return err
	}
	return onetime.Invalidate(ctx, q, tenantID, UUIDString(userID), PurposeMFAChallenge, PurposeMFAStep, PurposePanelMFA)
}

// EndSessions ends every open session of the user, in the browser, in the admin
// panel and of the clients, and the open second-factor challenges, as part of the transaction of
// q. So a password change, a suspension and a reset of the factor all leave
// nothing behind that a sign-in started earlier could finish.
func EndSessions(ctx context.Context, q *dbgen.Queries, tenantID string, userID pgtype.UUID) error {
	if err := endPendingSignIns(ctx, q, tenantID, userID); err != nil {
		return err
	}
	// A code that was issued before the password changed, or the user was
	// suspended or reset, is no proof of the person who holds the account now.
	if _, err := q.DeleteEnrolmentCode(ctx, dbgen.DeleteEnrolmentCodeParams{TenantID: tenantID, UserID: userID}); err != nil {
		return err
	}
	if err := q.EndUserPanelSessions(ctx, dbgen.EndUserPanelSessionsParams{TenantID: tenantID, UserID: userID}); err != nil {
		return err
	}
	if err := q.EndUserSSOSessions(ctx, dbgen.EndUserSSOSessionsParams{TenantID: tenantID, UserID: userID}); err != nil {
		return err
	}
	return q.EndUserSessions(ctx, dbgen.EndUserSessionsParams{TenantID: tenantID, UserID: userID})
}

// endOtherSessions is EndSessions for every session but the sign-in in the
// browser keep and the sessions of clients that belong to it.
func endOtherSessions(ctx context.Context, q *dbgen.Queries, tenantID string, userID, keep pgtype.UUID) error {
	if err := endPendingSignIns(ctx, q, tenantID, userID); err != nil {
		return err
	}
	// A code that was issued before the password changed, or the user was
	// suspended or reset, is no proof of the person who holds the account now.
	if _, err := q.DeleteEnrolmentCode(ctx, dbgen.DeleteEnrolmentCodeParams{TenantID: tenantID, UserID: userID}); err != nil {
		return err
	}
	if err := q.EndUserPanelSessions(ctx, dbgen.EndUserPanelSessionsParams{TenantID: tenantID, UserID: userID}); err != nil {
		return err
	}
	if err := q.EndUserSSOSessionsExcept(ctx, dbgen.EndUserSSOSessionsExceptParams{TenantID: tenantID, UserID: userID, Keep: keep}); err != nil {
		return err
	}
	return q.EndUserSessionsExcept(ctx, dbgen.EndUserSessionsExceptParams{TenantID: tenantID, UserID: userID, Keep: keep})
}

// EndOtherSessions ends every open session of the user except the sign-in in
// the browser keep and the sessions of clients that belong to it. It is what
// "sign out everywhere else" does.
func EndOtherSessions(ctx context.Context, pool *pgxpool.Pool, tenantID string, userID, keep pgtype.UUID) error {
	return pgx.BeginFunc(ctx, pool, func(tx pgx.Tx) error {
		return endOtherSessions(ctx, dbgen.New(tx), tenantID, userID, keep)
	})
}

// OpenSessionClient returns the client of the session, or ErrNotFound if there
// is no such session or it has ended.
func OpenSessionClient(ctx context.Context, pool *pgxpool.Pool, tenantID, sessionID string) (string, error) {
	var id pgtype.UUID
	if err := id.Scan(sessionID); err != nil {
		return "", ErrNotFound
	}
	client, err := dbgen.New(pool).OpenSessionClient(ctx, dbgen.OpenSessionClientParams{TenantID: tenantID, ID: id})
	return client, translate(err)
}

// OpenSession is a session that has not ended.
type OpenSession struct {
	UserID   pgtype.UUID
	ClientID string
	// Scopes are the scopes of the sign-in; empty for a session of the direct API.
	Scopes []string
}

// GetOpenSession returns the session, or ErrNotFound if there is none, it has
// ended, or it has no offline_access and the sign-in in the browser that it
// belongs to has ended.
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

// The kinds of a UserSession.
const (
	SessionSSO    = "sso"
	SessionClient = "client"
)

// UserSession is an open session of a user: a sign-in in a browser, or the
// session of a client.
type UserSession struct {
	ID   pgtype.UUID
	Kind string
	// ClientID is empty for a sign-in in a browser.
	ClientID string
	// SSOSessionID is the sign-in that a client session belongs to. It is
	// invalid for a sign-in and for a session of the direct API.
	SSOSessionID                               pgtype.UUID
	CreatedAt, LastUsedAt, AuthTime, ExpiresAt time.Time
}

// ListSessions returns up to limit open sessions of the user after the session
// id after, in id order. The zero UUID starts at the beginning.
func ListSessions(ctx context.Context, pool *pgxpool.Pool, tenantID string, userID, after pgtype.UUID, limit int) ([]UserSession, error) {
	rows, err := dbgen.New(pool).ListUserSessions(ctx, dbgen.ListUserSessionsParams{TenantID: tenantID, UserID: userID, After: after, MaxRows: int32(limit)})
	if err != nil {
		return nil, err
	}
	out := make([]UserSession, len(rows))
	for i, row := range rows {
		out[i] = UserSession{
			ID: row.ID, Kind: row.Kind, ClientID: row.ClientID, SSOSessionID: row.SsoSessionID,
			CreatedAt: row.CreatedAt.Time, LastUsedAt: row.LastUsedAt.Time, AuthTime: row.AuthTime.Time, ExpiresAt: row.ExpiresAt.Time,
		}
	}
	return out, nil
}

// EndUserSession ends one session of the user and says which kind it was. A
// sign-in in a browser ends with the sessions of the clients that belong to it,
// so their refresh tokens stop. It returns ErrNotFound if the user has no open
// session with the id.
func EndUserSession(ctx context.Context, pool *pgxpool.Pool, tenantID string, userID, id pgtype.UUID) (kind string, err error) {
	err = pgx.BeginFunc(ctx, pool, func(tx pgx.Tx) error {
		q := dbgen.New(tx)
		n, err := q.EndUserSSOSession(ctx, dbgen.EndUserSSOSessionParams{TenantID: tenantID, UserID: userID, ID: id})
		if err != nil {
			return err
		}
		if n > 0 {
			kind = SessionSSO
			return q.EndSSOClientSessions(ctx, dbgen.EndSSOClientSessionsParams{TenantID: tenantID, SsoSessionID: id})
		}
		n, err = q.EndUserClientSession(ctx, dbgen.EndUserClientSessionParams{TenantID: tenantID, UserID: userID, ID: id})
		if err != nil {
			return err
		}
		if n == 0 {
			return ErrNotFound
		}
		kind = SessionClient
		return nil
	})
	return kind, err
}

// EndUserSessions ends every open session of the user, in the browser and of the
// clients.
func EndUserSessions(ctx context.Context, pool *pgxpool.Pool, tenantID string, userID pgtype.UUID) error {
	return pgx.BeginFunc(ctx, pool, func(tx pgx.Tx) error {
		return EndSessions(ctx, dbgen.New(tx), tenantID, userID)
	})
}
