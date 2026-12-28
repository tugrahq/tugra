// Package management decides who may call the management API: it accepts only
// access tokens for the audience tugra, reads the permissions of the caller from
// the database, and applies the escalation rules.
package management

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"slices"
	"strconv"
	"strings"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/tugrahq/tugra/internal/directory"
	"github.com/tugrahq/tugra/internal/identity"
	"github.com/tugrahq/tugra/internal/keys"
	"github.com/tugrahq/tugra/internal/logsafe"
	"github.com/tugrahq/tugra/internal/panelsession"
	"github.com/tugrahq/tugra/internal/pat"
	"github.com/tugrahq/tugra/internal/ratelimit"
)

var (
	// ErrUnauthenticated reports a missing or unacceptable token.
	ErrUnauthenticated = errors.New("no valid management token")
	// ErrForbidden reports a caller without the permission.
	ErrForbidden = errors.New("missing permission")
	// ErrEscalation reports a change that would give a caller more than they hold.
	ErrEscalation = errors.New("the change involves tugra: permissions the caller does not hold")
	// ErrSystemOnly reports a change that only a system administrator may make.
	ErrSystemOnly = errors.New("only a system administrator may do this: it concerns the management API, a client with a login_url or a login_client")
)

// Principal is the caller of the management API.
type Principal struct {
	// Realm is the tenant that issued the token, or directory.SystemTenant.
	Realm string
	// Client is true if the token belongs to a client, false if to a user.
	Client bool
	// Subject is the client id or the user id.
	Subject string
	// Permissions are those the caller holds now, not those in the token.
	Permissions []string
	// Panel is true if the caller is signed in to the admin panel and used its
	// session cookie, not a token.
	Panel bool
	// Token is the id of the personal access token that the caller used, or
	// empty for another credential. Such a caller is a user, and holds of their
	// permissions only those that the token names.
	Token string
}

// System reports whether the caller is a system administrator or system client.
func (p Principal) System() bool { return p.Realm == directory.SystemTenant }

// CanAccessTenant reports whether the caller may manage tenant. System callers
// may manage every tenant, others only their own.
func (p Principal) CanAccessTenant(tenant string) bool { return p.System() || p.Realm == tenant }

// Has reports whether the caller holds permission. System callers hold all.
func (p Principal) Has(permission string) bool {
	return p.System() || slices.Contains(p.Permissions, permission)
}

// MayHandleRole checks the escalation rule for roles. before and after are the
// permissions of the role before and after the change; use nil for a role that
// is created or deleted. It also applies to assigning a role or removing it
// from a user or client.
func (p Principal) MayHandleRole(before, after []string) error {
	return p.mayHold(before, after)
}

// MayManageSubject checks the escalation rule for users and clients: the
// permissions the user or client holds now.
func (p Principal) MayManageSubject(held []string) error {
	return p.mayHold(held)
}

// ClientState is what decides whether only a system administrator may change a
// client.
type ClientState struct {
	ManagementAPI bool
	// LoginURL is true if the client has a login_url. Such a client hands the
	// sign-in of its users to another application, so it is as sensitive as
	// one that manages Tugra.
	LoginURL bool
	// LoginClient is true if the client is the login_client of another one. Its
	// secret answers for who signed in, so whoever can change it can sign in as
	// any user of the tenant.
	LoginClient bool
	Permissions []string
}

func (s ClientState) systemOnly() bool {
	return s.ManagementAPI || s.LoginURL || s.LoginClient || slices.ContainsFunc(s.Permissions, isManagement)
}

// MayChangeClient checks the rule for clients with access to the management
// API, a login_url or the role of a login_client, before and after the change;
// use the zero value for a client that is created or deleted.
func (p Principal) MayChangeClient(before, after ClientState) error {
	if !p.System() && (before.systemOnly() || after.systemOnly()) {
		return ErrSystemOnly
	}
	return nil
}

func (p Principal) mayHold(sets ...[]string) error {
	if p.System() {
		return nil
	}
	for _, set := range sets {
		for _, permission := range set {
			if isManagement(permission) && !slices.Contains(p.Permissions, permission) {
				return ErrEscalation
			}
		}
	}
	return nil
}

func isManagement(permission string) bool {
	return strings.HasPrefix(permission, directory.ManagementPrefix)
}

// Authenticator checks management tokens.
type Authenticator struct {
	pool   *pgxpool.Pool
	keys   *keys.Store
	logger *slog.Logger
	panel  *panelsession.Service
	tokens *pat.Service
}

// AcceptPersonalTokens makes the authenticator accept personal access tokens as
// bearer tokens, for the requests that Authenticate serves. Call it before the
// first request. Without it, such a token is as invalid as any other text.
func (a *Authenticator) AcceptPersonalTokens(tokens *pat.Service) { a.tokens = tokens }

// AcceptPanelSessions makes the authenticator accept the session cookie of the
// admin panel from a request that has no Authorization header. A request with a
// token is judged by the token, whatever cookie it carries. Call it before the
// first request.
func (a *Authenticator) AcceptPanelSessions(sessions *panelsession.Service) { a.panel = sessions }

// panelRequest reports whether the request is one of the admin panel: it has the
// cookie and no Authorization header.
func (a *Authenticator) panelRequest(r *http.Request) bool {
	return a.panel != nil && r.Header.Get("Authorization") == "" && a.panel.HasCookie(r)
}

// authorizePanel authenticates a request of the admin panel. The realm of the
// session is the realm of the caller, and what the caller may do is read from
// the database, as for a token. A request that changes something also has to
// prove that it comes from the panel, see panelsession.Service.Verify. If it
// returns false it has answered the request.
func (a *Authenticator) authorizePanel(w http.ResponseWriter, r *http.Request, permission string) (Principal, bool) {
	w.Header().Set("Cache-Control", "no-store")
	sess, err := a.panel.Resolve(r.Context(), r)
	if err == nil {
		err = a.panel.Verify(r, sess)
	}
	switch {
	case errors.Is(err, panelsession.ErrNoSession):
		a.panel.Forget(w)
		reply(w, http.StatusUnauthorized, "invalid_session")
	case errors.Is(err, panelsession.ErrCSRF):
		reply(w, http.StatusForbidden, "csrf_failed")
	case err != nil:
		a.logger.Error("cannot check the panel session", "error", err.Error())
		reply(w, http.StatusInternalServerError, "server_error")
	default:
		p := Principal{Realm: sess.Realm, Subject: sess.Subject(), Permissions: sess.Access.Permissions, Panel: true}
		if permission != "" && !p.Has(permission) {
			reply(w, http.StatusForbidden, "insufficient_permission")
			return Principal{}, false
		}
		return p, true
	}
	return Principal{}, false
}

// NewAuthenticator returns an Authenticator for the tokens signed with keys.
func NewAuthenticator(pool *pgxpool.Pool, keys *keys.Store, logger *slog.Logger) *Authenticator {
	return &Authenticator{pool: pool, keys: keys, logger: logger}
}

// Authenticate returns the caller of a request to the realm, whose issuer is
// issuerURL. The token must be a valid access token for the audience tugra. The
// permissions come from the database, and the client, user and session must
// still be in good standing.
func (a *Authenticator) Authenticate(ctx context.Context, realm, issuerURL string, r *http.Request) (Principal, error) {
	bearer, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	if !ok || bearer == "" {
		return Principal{}, ErrUnauthenticated
	}
	// A personal access token is opaque, so the prefix decides before any
	// attempt to read a JWT. This is the one place that accepts it.
	if pat.Looks(bearer) {
		return a.authenticateToken(ctx, realm, r, bearer)
	}
	claims, err := a.verify(ctx, realm, issuerURL, bearer)
	if err != nil {
		return Principal{}, err
	}
	// Only a sign-in has a session, so a client id that looks like a user id
	// cannot turn a user token into a client token.
	p := Principal{Realm: realm, Subject: claims.Subject, Client: claims.SessionID == ""}
	var access directory.Access
	if p.Client {
		if claims.ClientID != claims.Subject {
			return Principal{}, ErrUnauthenticated
		}
		if err := a.checkClient(ctx, realm, claims.Subject); err != nil {
			return Principal{}, err
		}
		access, err = directory.ClientAccess(ctx, a.pool, realm, claims.Subject)
		if err != nil {
			return Principal{}, err
		}
	} else {
		access, err = a.userAccess(ctx, realm, claims)
		if err != nil {
			return Principal{}, err
		}
	}
	p.Permissions = access.Permissions
	return p, nil
}

// authenticateToken authenticates a personal access token. The realm is the
// tenant of the request, or "" to take the tenant of the token (for requests
// that name none). The system realm has no such tokens. What the caller may do
// is the part of the scopes of the token that its user holds now, so a role that
// is taken away from the user takes the permission from the token at once.
func (a *Authenticator) authenticateToken(ctx context.Context, realm string, r *http.Request, bearer string) (Principal, error) {
	if a.tokens == nil || realm == directory.SystemTenant {
		return Principal{}, ErrUnauthenticated
	}
	token, err := a.tokens.Authenticate(ctx, realm, r, bearer)
	if errors.Is(err, pat.ErrInvalid) {
		return Principal{}, ErrUnauthenticated
	}
	if err != nil {
		return Principal{}, err
	}
	access, err := directory.PersonalTokenAccess(ctx, a.pool, token.Tenant, token.UserID, token.Scopes)
	if errors.Is(err, directory.ErrNotFound) {
		return Principal{}, ErrUnauthenticated
	}
	if err != nil {
		return Principal{}, err
	}
	return Principal{Realm: token.Tenant, Subject: directory.UUIDString(token.UserID), Permissions: access.Permissions, Token: token.ID}, nil
}

type tokenClaims struct {
	jwt.Claims
	ClientID  string `json:"client_id"`
	SessionID string `json:"sid"`
}

func (a *Authenticator) verify(ctx context.Context, realm, issuerURL, bearer string) (tokenClaims, error) {
	var claims tokenClaims
	parsed, err := jwt.ParseSigned(bearer, []jose.SignatureAlgorithm{jose.RS256})
	if err != nil || len(parsed.Headers) != 1 || parsed.Headers[0].ExtraHeaders[jose.HeaderType] != "at+jwt" {
		return claims, ErrUnauthenticated
	}
	set, err := a.keys.Public(ctx, realm)
	if err != nil {
		return claims, fmt.Errorf("cannot read the signing keys: %w", err)
	}
	found := set.Key(parsed.Headers[0].KeyID)
	if len(found) != 1 {
		return claims, ErrUnauthenticated
	}
	if err := parsed.Claims(found[0].Key, &claims); err != nil {
		return claims, ErrUnauthenticated
	}
	expected := jwt.Expected{Issuer: issuerURL, AnyAudience: jwt.Audience{directory.ManagementAudience}}
	if err := claims.Validate(expected); err != nil || claims.Subject == "" || claims.Expiry == nil {
		return claims, ErrUnauthenticated
	}
	// The token lists no other audience that could be confused with a client's.
	if len(claims.Audience) != 1 {
		return claims, ErrUnauthenticated
	}
	return claims, nil
}

// checkClient refuses a token of a client that is gone, disabled or may not use
// the management API. It applies to the tokens of the client and to those of the
// users who signed in through it.
func (a *Authenticator) checkClient(ctx context.Context, realm, id string) error {
	client, err := directory.GetClient(ctx, a.pool, realm, id)
	if errors.Is(err, directory.ErrNotFound) || err == nil && (client.Disabled || !client.ManagementAPI) {
		return ErrUnauthenticated
	}
	return err
}

func (a *Authenticator) userAccess(ctx context.Context, realm string, claims tokenClaims) (directory.Access, error) {
	var id pgtype.UUID
	if err := id.Scan(claims.Subject); err != nil || claims.SessionID == "" {
		return directory.Access{}, ErrUnauthenticated
	}
	client, err := directory.OpenSessionClient(ctx, a.pool, realm, claims.SessionID)
	if errors.Is(err, directory.ErrNotFound) {
		return directory.Access{}, ErrUnauthenticated
	}
	if err != nil {
		return directory.Access{}, err
	}
	// The client that the user signed in through, as for a client token.
	if err := a.checkClient(ctx, realm, client); err != nil {
		return directory.Access{}, err
	}
	user, err := directory.GetUser(ctx, a.pool, realm, id)
	if errors.Is(err, directory.ErrNotFound) {
		return directory.Access{}, ErrUnauthenticated
	}
	if err != nil {
		return directory.Access{}, err
	}
	if user.State != "active" {
		return directory.Access{}, ErrUnauthenticated
	}
	return directory.UserAccess(ctx, a.pool, realm, id)
}

// AuthorizeSCIM authenticates a request to the SCIM endpoint of tenant. Only the
// access token of a client of the tenant itself is accepted, with the audience
// tugra: not a token of a user, of the system realm or of another tenant, and
// not the cookie of the admin panel. The client must hold permission now, which
// is read from the database, and no permission of the system realm counts.
// It returns ErrUnauthenticated or ErrForbidden, or another error for a failure
// that is not the caller's. The credential is checked in Authenticate, which is
// the one place that decides what a bearer token stands for.
func (a *Authenticator) AuthorizeSCIM(r *http.Request, tenant, publicURL, permission string) (Principal, error) {
	// A personal access token belongs to a user, and SCIM takes a client only.
	if bearer, _ := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer "); pat.Looks(bearer) {
		return Principal{}, ErrUnauthenticated
	}
	p, err := a.Authenticate(r.Context(), tenant, publicURL+"/t/"+tenant, r)
	switch {
	case err != nil:
		return Principal{}, err
	case !p.Client || p.Realm != tenant:
		return Principal{}, ErrUnauthenticated
	case !slices.Contains(p.Permissions, permission):
		return Principal{}, ErrForbidden
	}
	return p, nil
}

// Authorize authenticates the caller and requires permission. If it returns
// false it has answered the request: 401 or 403 as {"error": code}.
func (a *Authenticator) Authorize(w http.ResponseWriter, r *http.Request, realm, issuerURL, permission string) (Principal, bool) {
	w.Header().Set("Cache-Control", "no-store")
	p, err := a.Authenticate(r.Context(), realm, issuerURL, r)
	var limited *ratelimit.LimitedError
	switch {
	case errors.As(err, &limited):
		w.Header().Set("Retry-After", strconv.Itoa(limited.Seconds()))
		reply(w, http.StatusTooManyRequests, "rate_limited")
	case errors.Is(err, ErrUnauthenticated):
		w.Header().Set("WWW-Authenticate", `Bearer realm="tugra"`)
		reply(w, http.StatusUnauthorized, "invalid_token")
	case err != nil:
		a.logger.Error("cannot check the management token", "realm", logsafe.Clean(realm), "error", err.Error())
		reply(w, http.StatusInternalServerError, "server_error")
	case permission != "" && !p.Has(permission):
		reply(w, http.StatusForbidden, "insufficient_permission")
	default:
		return p, true
	}
	return Principal{}, false
}

// AuthorizeTenant is Authorize for a request about tenant. A system token and a
// token of the tenant itself can both be right, so the issuer of the token, read
// before it is verified, picks the realm it is verified in. Verification then
// requires that issuer, so the choice grants nothing. An empty tenant means a
// request about the instance, which only the system realm can make.
func (a *Authenticator) AuthorizeTenant(w http.ResponseWriter, r *http.Request, tenant, publicURL, permission string) (Principal, bool) {
	var (
		p  Principal
		ok bool
	)
	if a.panelRequest(r) {
		// The session names its realm.
		p, ok = a.authorizePanel(w, r, permission)
	} else {
		realm := tenant
		// An id that cannot name a tenant must not reach the database, where
		// it could fail; only a system token can pass, and the handler then
		// answers 404.
		if tenant == "" || !identity.WellFormedTenantID(tenant) || unverifiedIssuer(r) == publicURL+"/system" {
			realm = directory.SystemTenant
		}
		issuer := publicURL + "/t/" + realm
		if realm == directory.SystemTenant {
			issuer = publicURL + "/system"
		}
		p, ok = a.Authorize(w, r, realm, issuer, permission)
	}
	if !ok {
		return p, false
	}
	if !p.CanAccessTenant(tenant) && tenant != "" || tenant == "" && !p.System() {
		reply(w, http.StatusForbidden, "insufficient_permission")
		return Principal{}, false
	}
	return p, true
}

// AuthorizeSelf authenticates the caller of a request that is about the caller
// and needs no permission: any valid management token will do, from the system
// realm or from a tenant. The issuer of the token, read before it is verified,
// picks the realm, and verification then requires that issuer, so the choice
// grants nothing. A token of an unknown realm is as invalid as a bad one. If it
// returns false it has answered the request.
func (a *Authenticator) AuthorizeSelf(w http.ResponseWriter, r *http.Request, publicURL string) (Principal, bool) {
	if a.panelRequest(r) {
		return a.authorizePanel(w, r, "")
	}
	if bearer, _ := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer "); pat.Looks(bearer) {
		// The token names its tenant.
		return a.Authorize(w, r, "", "", "")
	}
	realm, issuer := directory.SystemTenant, publicURL+"/system"
	if iss := unverifiedIssuer(r); iss != issuer {
		id, ok := strings.CutPrefix(iss, publicURL+"/t/")
		if _, err := directory.GetTenant(r.Context(), a.pool, id); !ok || id == directory.SystemTenant || err != nil {
			if err != nil && !errors.Is(err, directory.ErrNotFound) {
				a.logger.Error("cannot check the management token", "error", err.Error())
				w.Header().Set("Cache-Control", "no-store")
				reply(w, http.StatusInternalServerError, "server_error")
				return Principal{}, false
			}
			w.Header().Set("Cache-Control", "no-store")
			w.Header().Set("WWW-Authenticate", `Bearer realm="tugra"`)
			reply(w, http.StatusUnauthorized, "invalid_token")
			return Principal{}, false
		}
		realm, issuer = id, iss
	}
	return a.Authorize(w, r, realm, issuer, "")
}

// unverifiedIssuer returns the iss claim of the bearer token, or "".
func unverifiedIssuer(r *http.Request) string {
	bearer, _ := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	parsed, err := jwt.ParseSigned(bearer, []jose.SignatureAlgorithm{jose.RS256})
	if err != nil {
		return ""
	}
	var claims jwt.Claims
	if parsed.UnsafeClaimsWithoutVerification(&claims) != nil {
		return ""
	}
	return claims.Issuer
}

func reply(w http.ResponseWriter, status int, code string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = fmt.Fprintf(w, `{"error":%q}`+"\n", code)
}
