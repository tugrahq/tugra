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
	"github.com/tugrahq/tugra/internal/suspicious"
	"github.com/tugrahq/tugra/internal/token"
)

const (
	// grace is how long a refresh token that was used still gets the same
	// answer, which covers requests that arrive together.
	grace = 10 * time.Second
)

// ErrInvalidGrant covers every reason a refresh token is refused.
var ErrInvalidGrant = errors.New("invalid refresh token")

// ErrInvalidScope is returned for a refresh that asks for other scopes than the
// session has. Nothing is used up.
var ErrInvalidScope = errors.New("a refresh keeps the scope of the session")

// ErrConsentRequired says that the user has not agreed to what a client that
// requires consent asks for. It is a directory.ErrNotFound: there is no grant.
var ErrConsentRequired = fmt.Errorf("%w: the user has not consented", directory.ErrNotFound)

// ReuseError is an ErrInvalidGrant for a refresh token that was used before.
// The session is ended. It names the session and its user for the audit log.
type ReuseError struct{ SessionID, UserID string }

func (e *ReuseError) Error() string { return ErrInvalidGrant.Error() + " (reused)" }

// Unwrap makes errors.Is(err, ErrInvalidGrant) true.
func (e *ReuseError) Unwrap() error { return ErrInvalidGrant }

// OfflineAccess is the scope that asks for a refresh token in the browser flow.
const OfflineAccess = "offline_access"

// How a user signed in, as the amr claim of RFC 8176 names the methods.
var (
	// Password is a sign-in with a password only.
	Password = []string{"pwd"}
	// PasswordAndTOTP is a password and a code of an authenticator app.
	PasswordAndTOTP = []string{"pwd", "otp", "mfa"}
	// Federated is a sign-in with an external identity provider (Google or
	// Apple) and nothing else.
	Federated = []string{"fed"}
	// FederatedAndTOTP is a federated sign-in and a code of an authenticator app.
	FederatedAndTOTP = []string{"fed", "otp", "mfa"}
)

// PasskeyAMR is the amr of a sign-in with a passkey (RFC 8176): hwk for a key
// that stays on the device, swk for a synced one. A passkey that checked the
// user (a PIN, a fingerprint, a face) is a second factor in one step: user and
// mfa are added. first is the method before it, "pwd" for a password that the
// passkey follows, or empty if the passkey is the only step.
func PasskeyAMR(first string, synced, verified bool) []string {
	var amr []string
	if first != "" {
		amr = append(amr, first)
	}
	if synced {
		amr = append(amr, "swk")
	} else {
		amr = append(amr, "hwk")
	}
	if verified || first != "" {
		if verified {
			amr = append(amr, "user")
		}
		amr = append(amr, "mfa")
	}
	return amr
}

// Tokens are what a client receives for a session.
type Tokens struct {
	Access string
	// ID is the ID token. It is issued when a browser sign-in is granted the
	// openid scope, and is empty otherwise: a refresh issues none.
	ID string
	// Refresh is empty if the client may not refresh.
	Refresh string
}

// Login says what the ID token of a browser sign-in holds.
type Login struct {
	// Nonce is the nonce of the authorization request, empty if there was none.
	Nonce string
	// AuthTime is when the user signed in.
	AuthTime time.Time
}

// Service manages the sessions of every tenant.
type Service struct {
	pool   *pgxpool.Pool
	box    *encrypt.Box
	issuer *token.Issuer
	watch  *suspicious.Detector
}

// WatchSignIns makes the service tell d of every sign-in of the direct API that
// it starts a session for (not of a session that belongs to a single sign-on
// session, which the browser sign-in has told d of). Set it before the service
// is used.
func (s *Service) WatchSignIns(d *suspicious.Detector) { s.watch = d }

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
	return s.StartWith(ctx, tenant, issuerURL, user, client, audience, Password)
}

// StartWith is Start for a user who signed in by the methods amr, one of the
// lists above. The tokens of the session say so, also after a refresh.
func (s *Service) StartWith(ctx context.Context, tenant, issuerURL string, user directory.User, client directory.Client, audience string, amr []string) (Tokens, error) {
	tokens, _, err := s.start(ctx, tenant, issuerURL, user, client, audience, pgtype.UUID{}, nil, Login{}, amr, "")
	return tokens, err
}

// StartFederated is StartWith for a user who signed in with an identity
// provider ("google" or "apple"): the tokens, also after a refresh, carry the
// claim idp.
func (s *Service) StartFederated(ctx context.Context, tenant, issuerURL string, user directory.User, client directory.Client, audience string, amr []string, idp string) (Tokens, error) {
	tokens, _, err := s.start(ctx, tenant, issuerURL, user, client, audience, pgtype.UUID{}, nil, Login{}, amr, idp)
	return tokens, err
}

// StartInSSO is Start for a sign-in in a browser: the session belongs to the
// single sign-on session, keeps the granted scopes and has the amr of that
// session. Ending that session ends
// it. Without offline_access it also ends when that session runs out. A
// refresh token is issued only if the client holds the refresh_token grant and
// the scopes include offline_access. It returns the id of the new session, and
// directory.ErrNotFound if the user is not active, or the single sign-on
// session has ended or belongs to another user. With the openid scope it also
// issues an ID token, which login describes.
func (s *Service) StartInSSO(ctx context.Context, tenant, issuerURL string, user directory.User, client directory.Client, audience string, ssoSessionID pgtype.UUID, scopes []string, login Login) (Tokens, pgtype.UUID, error) {
	if !ssoSessionID.Valid {
		return Tokens{}, pgtype.UUID{}, directory.ErrNotFound
	}
	return s.start(ctx, tenant, issuerURL, user, client, audience, ssoSessionID, scopes, login, nil, "")
}

// Revoke ends a session of any client, and so stops its refresh tokens. A
// session that has ended already is not an error.
func (s *Service) Revoke(ctx context.Context, tenant string, sessionID pgtype.UUID) error {
	return dbgen.New(s.pool).ForceEndSession(ctx, dbgen.ForceEndSessionParams{TenantID: tenant, ID: sessionID})
}

func (s *Service) start(ctx context.Context, tenant, issuerURL string, user directory.User, client directory.Client, audience string, ssoSessionID pgtype.UUID, scopes []string, login Login, amr []string, idp string) (Tokens, pgtype.UUID, error) {
	var sid pgtype.UUID
	var refresh string
	err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		q := dbgen.New(tx)
		var err error
		// The one place where a session, and so a token for a user, begins: a
		// client that requires consent gets one only through a browser sign-in
		// whose scopes the user granted.
		if client.RequireConsent {
			if !ssoSessionID.Valid {
				return ErrConsentRequired
			}
			granted, err := q.LockConsentScopes(ctx, dbgen.LockConsentScopesParams{TenantID: tenant, UserID: user.ID, ClientID: client.ID})
			if errors.Is(err, pgx.ErrNoRows) || (err == nil && !directory.ConsentCovers(granted, scopes)) {
				return ErrConsentRequired
			}
			if err != nil {
				return err
			}
		}
		if ssoSessionID.Valid {
			// The session repeats how the user signed in to the browser.
			var started dbgen.StartSSOClientSessionRow
			started, err = q.StartSSOClientSession(ctx, dbgen.StartSSOClientSessionParams{TenantID: tenant, UserID: user.ID, ClientID: client.ID, SsoSessionID: ssoSessionID, Scopes: slices.Concat([]string{}, scopes)})
			sid, amr, idp = started.ID, started.Amr, started.Idp.String
		} else {
			sid, err = q.StartSession(ctx, dbgen.StartSessionParams{TenantID: tenant, UserID: user.ID, ClientID: client.ID, Amr: amr, Idp: idp, SessionEpoch: user.SessionEpoch})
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
	if !ssoSessionID.Valid {
		s.watch.SignedIn(ctx, tenant, user.ID, amr)
	}
	tokens, err := s.tokens(ctx, tenant, issuerURL, client, audience, sid, user.ID, refresh, scopes, &login, amr, idp)
	return tokens, sid, err
}

// Refresh exchanges a refresh token for new tokens. The old token stops
// working, except that for a few seconds it returns the same new token.
// Presenting it after that ends the session. The new tokens keep the scopes of
// the session: scopes, if any are asked for, have to be exactly those.
func (s *Service) Refresh(ctx context.Context, tenant, issuerURL string, client directory.Client, presented string, scopes ...string) (Tokens, error) {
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
		if row.ClientID != client.ID || row.EndedAt.Valid || row.UserState != "active" || !row.SignInAlive ||
			now.After(row.CreatedAt.Time.Add(idle)) || now.After(row.SessionCreatedAt.Time.Add(maximum)) {
			return ErrInvalidGrant
		}
		// A revoked grant ends the session. This also covers a client that
		// requires consent only since the session began.
		if client.RequireConsent {
			granted, err := q.ConsentScopes(ctx, dbgen.ConsentScopesParams{TenantID: tenant, UserID: row.UserID, ClientID: client.ID})
			if errors.Is(err, pgx.ErrNoRows) || (err == nil && !directory.ConsentCovers(granted, row.Scopes)) {
				return ErrInvalidGrant
			}
			if err != nil {
				return err
			}
		}
		if len(scopes) > 0 && !slices.Equal(slices.Sorted(slices.Values(scopes)), slices.Sorted(slices.Values(row.Scopes))) {
			return ErrInvalidScope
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
	// A session of the browser flow keeps the time of its sign-in, which the new
	// ID token repeats. It has no nonce (OpenID Connect Core section 12.2).
	var login *Login
	if row.AuthTime.Valid {
		login = &Login{AuthTime: row.AuthTime.Time}
	}
	return s.tokens(ctx, tenant, issuerURL, client, client.TokenAudience(), row.SessionID, row.UserID, next, row.Scopes, login, row.Amr, row.Idp.String)
}

// Revoked says what RevokeRefreshToken found.
type Revoked struct {
	// SessionID and UserID name the session of the token.
	SessionID, UserID string
	// Owned tells that the token belongs to the client. If it does not, nothing
	// was done.
	Owned bool
	// Ended tells that the session was open and has ended now.
	Ended bool
}

// RevokeRefreshToken ends the session of the refresh token if the token
// belongs to client, so that none of the tokens of the session works again. A
// token that was replaced already counts as well. A token that is unknown or
// belongs to another client is not an error: it returns the zero Revoked for an
// unknown one, and Owned false for the other.
func (s *Service) RevokeRefreshToken(ctx context.Context, tenant string, client directory.Client, presented string) (Revoked, error) {
	q := dbgen.New(s.pool)
	row, err := q.RefreshTokenSession(ctx, dbgen.RefreshTokenSessionParams{TenantID: tenant, Hash: hash(presented)})
	if errors.Is(err, pgx.ErrNoRows) {
		return Revoked{}, nil
	}
	if err != nil {
		return Revoked{}, err
	}
	out := Revoked{SessionID: directory.UUIDString(row.SessionID), UserID: directory.UUIDString(row.UserID), Owned: row.ClientID == client.ID}
	if !out.Owned || !row.Open {
		return out, nil
	}
	if err := q.ForceEndSession(ctx, dbgen.ForceEndSessionParams{TenantID: tenant, ID: row.SessionID}); err != nil {
		return Revoked{}, err
	}
	out.Ended = true
	return out, nil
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
// roles of the user, and an ID token if login is set and the scopes include
// openid.
func (s *Service) tokens(ctx context.Context, tenant, issuerURL string, client directory.Client, audience string, sid, userID pgtype.UUID, refresh string, scopes []string, login *Login, amr []string, idp string) (Tokens, error) {
	user, err := directory.GetUser(ctx, s.pool, tenant, userID)
	if err != nil {
		return Tokens{}, err
	}
	access, err := directory.UserAccess(ctx, s.pool, tenant, userID)
	if err != nil {
		return Tokens{}, err
	}
	settings, err := directory.GetSessionSettings(ctx, s.pool, tenant)
	if err != nil {
		return Tokens{}, err
	}
	accessToken, err := s.issuer.Access(ctx, tenant, issuerURL, token.Access{
		Subject: user.Subject(), Audience: audience, ClientID: client.ID, SessionID: directory.UUIDString(sid),
		Email: user.Email, Username: user.Username, Name: user.Name,
		Roles: access.Roles, Permissions: access.Permissions, RolesOnly: settings.RolesOnly(), Scope: strings.Join(scopes, " "), Metadata: settings.SelectMetadata(user.Metadata),
		AMR: amr, IDP: idp,
	})
	if err != nil {
		return Tokens{}, err
	}
	out := Tokens{Access: accessToken, Refresh: refresh}
	if login == nil || !slices.Contains(scopes, directory.ScopeOpenID) {
		return out, nil
	}
	profile, err := WithPhone(ctx, s.pool, tenant, user.ID, scopes, Profile(user, access, settings))
	if err != nil {
		return Tokens{}, err
	}
	out.ID, err = s.issuer.ID(ctx, tenant, issuerURL, token.ID{
		ClientID: client.ID, SessionID: directory.UUIDString(sid), Nonce: login.Nonce, AuthTime: login.AuthTime,
		AccessToken: accessToken, Scopes: scopes, AMR: amr, IDP: idp,
		Profile: profile,
	})
	return out, err
}

// WithPhone adds the phone number of the user to the profile if the scopes ask
// for it, so that the number is read only when it is used.
func WithPhone(ctx context.Context, pool *pgxpool.Pool, tenant string, user pgtype.UUID, scopes []string, p token.Profile) (token.Profile, error) {
	if !slices.Contains(scopes, directory.ScopePhone) {
		return p, nil
	}
	row, err := dbgen.New(pool).GetUserPhone(ctx, dbgen.GetUserPhoneParams{TenantID: tenant, UserID: user})
	if errors.Is(err, pgx.ErrNoRows) {
		return p, nil
	}
	p.Phone, p.PhoneVerified = row.Phone, row.Verified
	return p, err
}

// Profile returns what the ID token and UserInfo say about the user.
func Profile(user directory.User, access directory.Access, settings directory.Settings) token.Profile {
	return token.Profile{
		Subject: user.Subject(), Email: user.Email, Username: user.Username, Name: user.Name, EmailVerified: user.EmailVerified,
		Roles: access.Roles, Permissions: access.Permissions, RolesOnly: settings.RolesOnly(), Metadata: settings.SelectMetadata(user.Metadata),
	}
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
