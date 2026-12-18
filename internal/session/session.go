// Package session starts and ends sessions and manages their refresh tokens.
package session

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/tugrahq/tugra/internal/db/dbgen"
	"github.com/tugrahq/tugra/internal/directory"
	"github.com/tugrahq/tugra/internal/encrypt"
	"github.com/tugrahq/tugra/internal/token"
)

const (
	// grace is how long a refresh token that was used still gets the same
	// answer, which covers requests that arrive together.
	grace = 10 * time.Second
)

// ErrInvalidGrant covers every reason a refresh token is refused.
var ErrInvalidGrant = errors.New("invalid refresh token")

// ReuseError is an ErrInvalidGrant for a refresh token that was used before.
// The session is ended. It names the session and its user for the audit log.
type ReuseError struct{ SessionID, UserID string }

func (e *ReuseError) Error() string { return ErrInvalidGrant.Error() + " (reused)" }

// Unwrap makes errors.Is(err, ErrInvalidGrant) true.
func (e *ReuseError) Unwrap() error { return ErrInvalidGrant }

// OfflineAccess is the scope that asks for a refresh token in the browser flow.
const OfflineAccess = "offline_access"

// Tokens are what a client receives for a session.
type Tokens struct {
	Access string
	// Refresh is empty if the client may not refresh.
	Refresh string
}

// Service manages the sessions of every tenant.
type Service struct {
	pool   *pgxpool.Pool
	box    *encrypt.Box
	issuer *token.Issuer
}

// NewService returns a Service. box protects the successor of a refresh token
// for the grace period.
func NewService(pool *pgxpool.Pool, box *encrypt.Box, issuer *token.Issuer) *Service {
	return &Service{pool: pool, box: box, issuer: issuer}
}

// Start opens a session for a user who has signed in through the client. It
// returns ErrNotFound unless the user is active. The access token is for
// audience, which the client must have been allowed to request. A refresh token
// is issued if the client holds the refresh_token grant, except for the
// management audience: a refresh gives the client's own audience, so a
// management token needs a new sign-in.
func (s *Service) Start(ctx context.Context, tenant, issuerURL string, user directory.User, client directory.Client, audience string) (Tokens, error) {
	tokens, _, err := s.start(ctx, tenant, issuerURL, user, client, audience, pgtype.UUID{}, nil)
	return tokens, err
}

// StartInSSO is Start for a sign-in in a browser: the session belongs to the
// single sign-on session and ends with it, and it keeps the granted scopes. A
// refresh token is issued only if the client holds the refresh_token grant and
// the scopes include offline_access. It returns the id of the new session, and
// directory.ErrNotFound if the user is not active, or the single sign-on
// session has ended or belongs to another user.
func (s *Service) StartInSSO(ctx context.Context, tenant, issuerURL string, user directory.User, client directory.Client, audience string, ssoSessionID pgtype.UUID, scopes []string) (Tokens, pgtype.UUID, error) {
	if !ssoSessionID.Valid {
		return Tokens{}, pgtype.UUID{}, directory.ErrNotFound
	}
	return s.start(ctx, tenant, issuerURL, user, client, audience, ssoSessionID, scopes)
}

// Revoke ends a session of any client, and so stops its refresh tokens. A
// session that has ended already is not an error.
func (s *Service) Revoke(ctx context.Context, tenant string, sessionID pgtype.UUID) error {
	return dbgen.New(s.pool).ForceEndSession(ctx, dbgen.ForceEndSessionParams{TenantID: tenant, ID: sessionID})
}

func (s *Service) start(ctx context.Context, tenant, issuerURL string, user directory.User, client directory.Client, audience string, ssoSessionID pgtype.UUID, scopes []string) (Tokens, pgtype.UUID, error) {
	var sid pgtype.UUID
	var refresh string
	err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		q := dbgen.New(tx)
		var err error
		if ssoSessionID.Valid {
			sid, err = q.StartSSOClientSession(ctx, dbgen.StartSSOClientSessionParams{TenantID: tenant, UserID: user.ID, ClientID: client.ID, SsoSessionID: ssoSessionID, Scopes: slices.Concat([]string{}, scopes)})
		} else {
			sid, err = q.StartSession(ctx, dbgen.StartSessionParams{TenantID: tenant, UserID: user.ID, ClientID: client.ID})
		}
		if errors.Is(err, pgx.ErrNoRows) {
			return directory.ErrNotFound
		}
		// A session of the browser flow gets a refresh token only on request.
		if err != nil || audience == directory.ManagementAudience || !slices.Contains(client.Grants, directory.GrantRefreshToken) ||
			(ssoSessionID.Valid && !slices.Contains(scopes, OfflineAccess)) {
			return err
		}
		refresh = newToken()
		return q.AddRefreshToken(ctx, dbgen.AddRefreshTokenParams{TenantID: tenant, Hash: hash(refresh), SessionID: sid})
	})
	if err != nil {
		return Tokens{}, pgtype.UUID{}, err
	}
	tokens, err := s.tokens(ctx, tenant, issuerURL, client, audience, sid, user.ID, refresh, scopes)
	return tokens, sid, err
}

// Refresh exchanges a refresh token for new tokens. The old token stops
// working, except that for a few seconds it returns the same new token.
// Presenting it after that ends the session.
func (s *Service) Refresh(ctx context.Context, tenant, issuerURL string, client directory.Client, presented string) (Tokens, error) {
	var (
		row   dbgen.LockRefreshTokenRow
		next  string
		reuse bool
	)
	presentedHash := hash(presented)
	err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		q := dbgen.New(tx)
		var err error
		if row, err = q.LockRefreshToken(ctx, dbgen.LockRefreshTokenParams{TenantID: tenant, Hash: presentedHash}); errors.Is(err, pgx.ErrNoRows) {
			return ErrInvalidGrant
		} else if err != nil {
			return err
		}
		limits, err := q.TenantSettings(ctx, tenant)
		if err != nil {
			return err
		}
		now := row.Now.Time
		idle, maximum := time.Duration(limits.RefreshIdleSeconds)*time.Second, time.Duration(limits.RefreshMaxSeconds)*time.Second
		if row.ClientID != client.ID || row.EndedAt.Valid || row.UserState != "active" ||
			now.After(row.CreatedAt.Time.Add(idle)) || now.After(row.SessionCreatedAt.Time.Add(maximum)) {
			return ErrInvalidGrant
		}
		if !row.UsedAt.Valid {
			next = newToken()
			if err := q.AddRefreshToken(ctx, dbgen.AddRefreshTokenParams{TenantID: tenant, Hash: hash(next), SessionID: row.SessionID}); err != nil {
				return err
			}
			return q.UseRefreshToken(ctx, dbgen.UseRefreshTokenParams{
				TenantID: tenant, Hash: presentedHash, SuccessorSealed: s.box.Seal([]byte(next), use(tenant, presentedHash)),
			})
		}
		if row.SuccessorSealed != nil && now.Sub(row.UsedAt.Time) <= grace {
			opened, err := s.box.Open(row.SuccessorSealed, use(tenant, presentedHash))
			next = string(opened)
			return err
		}
		// Someone repeats a token that was already replaced: the token may have
		// been stolen, so nobody keeps the session.
		reuse = true
		return q.ForceEndSession(ctx, dbgen.ForceEndSessionParams{TenantID: tenant, ID: row.SessionID})
	})
	if err != nil {
		return Tokens{}, err
	}
	if reuse {
		return Tokens{}, &ReuseError{SessionID: directory.UUIDString(row.SessionID), UserID: directory.UUIDString(row.UserID)}
	}
	return s.tokens(ctx, tenant, issuerURL, client, client.TokenAudience(), row.SessionID, row.UserID, next, row.Scopes)
}

// End ends a session of the client. A session that does not exist, belongs to
// another client or has ended already is not an error.
func (s *Service) End(ctx context.Context, tenant string, client directory.Client, sessionID string) error {
	var id pgtype.UUID
	if err := id.Scan(sessionID); err != nil {
		return fmt.Errorf("%w: session_id is not a session id", directory.ErrInvalid)
	}
	_, err := dbgen.New(s.pool).EndSession(ctx, dbgen.EndSessionParams{TenantID: tenant, ID: id, ClientID: client.ID})
	return err
}

// tokens issues an access token for the session with the current name and
// roles of the user.
func (s *Service) tokens(ctx context.Context, tenant, issuerURL string, client directory.Client, audience string, sid, userID pgtype.UUID, refresh string, scopes []string) (Tokens, error) {
	user, err := directory.GetUser(ctx, s.pool, tenant, userID)
	if err != nil {
		return Tokens{}, err
	}
	access, err := directory.UserAccess(ctx, s.pool, tenant, userID)
	if err != nil {
		return Tokens{}, err
	}
	settings, err := directory.GetSettings(ctx, s.pool, tenant)
	if err != nil {
		return Tokens{}, err
	}
	accessToken, err := s.issuer.Access(ctx, tenant, issuerURL, token.Access{
		Subject: user.Subject(), Audience: audience, ClientID: client.ID, SessionID: directory.UUIDString(sid),
		Email: user.Email, Username: user.Username, Name: user.Name,
		Roles: access.Roles, Permissions: access.Permissions, Scope: strings.Join(scopes, " "), Metadata: settings.SelectMetadata(user.Metadata),
	})
	return Tokens{Access: accessToken, Refresh: refresh}, err
}

// retention is how long a session that ended or expired is kept before it is
// deleted.
const retention = 30 * 24 * time.Hour

// Purge forgets the successors of used refresh tokens after the grace period,
// deletes the refresh tokens that are too old to be used and deletes the
// sessions that ended or expired long ago.
func Purge(ctx context.Context, pool *pgxpool.Pool) error {
	q := dbgen.New(pool)
	if _, err := q.ForgetSealedSuccessors(ctx, grace.Seconds()); err != nil {
		return err
	}
	if _, err := q.DeleteExpiredRefreshTokens(ctx); err != nil {
		return err
	}
	_, err := q.DeleteOldSessions(ctx, retention.Seconds())
	return err
}

// newToken returns a random refresh token. It is long and random, so a plain
// SHA-256 hash is enough to store.
func newToken() string {
	b := make([]byte, 32)
	_, _ = rand.Read(b) // never fails since Go 1.24
	return base64.RawURLEncoding.EncodeToString(b)
}

func hash(token string) []byte {
	sum := sha256.Sum256([]byte(token))
	return sum[:]
}

// use binds a stored successor to the token it belongs to.
func use(tenant string, hash []byte) string {
	return fmt.Sprintf("refresh_successor/%s/%x", tenant, hash)
}
