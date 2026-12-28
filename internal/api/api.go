// Package api serves the management API below /api/v1. Every route is declared
// once in a table, from which the handlers are registered and the OpenAPI
// document is generated, so the two cannot differ.
package api

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"mime"
	"net/http"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/tugrahq/tugra/internal/audit"
	"github.com/tugrahq/tugra/internal/directory"
	"github.com/tugrahq/tugra/internal/egress"
	"github.com/tugrahq/tugra/internal/emailverify"
	"github.com/tugrahq/tugra/internal/enrolcode"
	"github.com/tugrahq/tugra/internal/identity"
	"github.com/tugrahq/tugra/internal/idp"
	"github.com/tugrahq/tugra/internal/idpstore"
	"github.com/tugrahq/tugra/internal/invitation"
	"github.com/tugrahq/tugra/internal/keys"
	"github.com/tugrahq/tugra/internal/ldapauth"
	"github.com/tugrahq/tugra/internal/logsafe"
	"github.com/tugrahq/tugra/internal/mail"
	"github.com/tugrahq/tugra/internal/management"
	"github.com/tugrahq/tugra/internal/notice"
	"github.com/tugrahq/tugra/internal/passkey"
	"github.com/tugrahq/tugra/internal/phone"
	"github.com/tugrahq/tugra/internal/ratelimit"
	"github.com/tugrahq/tugra/internal/samlidp"
	"github.com/tugrahq/tugra/internal/sms"
	"github.com/tugrahq/tugra/internal/totp"
)

const (
	prefix       = "/api/v1"
	maxBody      = 64 << 10
	defaultLimit = 100
	maxLimit     = 500
	// maxSearch is the longest search text, in characters.
	maxSearch = 100
)

// lockWait is how long a change waits for the management lock.
var lockWait = 15 * time.Second

// errBusy means that the change could not take the management lock in time. The
// caller may try again.
var errBusy = errors.New("too many management changes at once")

// retryAfter is the number of seconds that a busy answer asks the caller to wait.
const retryAfter = "5"

// API is the management API.
type API struct {
	pool       *pgxpool.Pool
	auth       *management.Authenticator
	keys       *keys.Store
	publicURL  string
	audit      *audit.Recorder
	logger     *slog.Logger
	mail       Mail
	factors    *totp.Store
	passkeys   *passkey.Store
	idps       *idpstore.Store
	oidc       *idp.OIDC
	outbound   *egress.Policy
	phones     *phone.Service
	sms        *sms.Store
	smsSender  *sms.Sender
	ldapStore  *ldapauth.Store
	ldapClient *ldapauth.Client
	saml       *samlidp.Service
	// guards limits the changes that hold the management lock. Each pins a
	// connection while it waits for the lock, and its work needs another one, so
	// without a limit enough waiting changes would take every connection and
	// the one that holds the lock could never finish.
	guards chan struct{}
}

// Mail is what the endpoints that are about email need.
type Mail struct {
	Store   *mail.Store
	Sender  mail.Sender
	Limiter *ratelimit.Limiter
	Verify  *emailverify.Service

	Invitations *invitation.Service
	// Notices tells users of a new email address. It may be nil.
	Notices *notice.Notifier
	// EnrolCodes issues the one-time codes that set up the first second factor.
	EnrolCodes *enrolcode.Store
}

// New returns the management API of the instance served at publicURL.
func New(pool *pgxpool.Pool, auth *management.Authenticator, signingKeys *keys.Store, smtp Mail, factors *totp.Store, publicURL string, recorder *audit.Recorder, logger *slog.Logger) *API {
	return &API{pool: pool, auth: auth, keys: signingKeys, mail: smtp, factors: factors, publicURL: publicURL, audit: recorder, logger: logger, guards: make(chan struct{}, max(1, int(pool.Config().MaxConns)/2))}
}

// Handler serves every route of the table.
func (a *API) Handler() http.Handler {
	mux := http.NewServeMux()
	for _, rt := range a.routes() {
		mux.HandleFunc(rt.method+" "+prefix+rt.path, a.serve(rt))
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if _, pattern := mux.Handler(r); pattern == "" {
			w = &routeError{ResponseWriter: w}
		}
		mux.ServeHTTP(w, r)
	})
}

// routeError turns the plain text 404 of the router, for a path that no route
// has, into the JSON error of the API. A 405 stays as the router makes it.
type routeError struct {
	http.ResponseWriter
	replaced bool
}

func (e *routeError) WriteHeader(status int) {
	if status != http.StatusNotFound {
		e.ResponseWriter.WriteHeader(status)
		return
	}
	h := e.Header()
	h.Set("Content-Type", "application/json")
	h.Set("Cache-Control", "no-store")
	e.ResponseWriter.WriteHeader(status)
	e.replaced = true
	_ = json.NewEncoder(e.ResponseWriter).Encode(errorBody{Error: "not_found"})
}

func (e *routeError) Write(b []byte) (int, error) {
	if e.replaced {
		return len(b), nil // the text of the router
	}
	return e.ResponseWriter.Write(b)
}

// route declares one endpoint.
type route struct {
	method, path string
	// permission is what the caller needs. A path without {tenant} is about
	// the instance and only for system callers.
	permission string
	tag        string
	summary    string
	// request and response are values of the body types, nil for none.
	request, response any
	status            int
	// paged adds the query parameters limit and after.
	paged bool
	// cursor is the value rule of the parameter after, if it is not plain
	// text: the cursor of a list of users is a user id.
	cursor string
	// searches adds the query parameter q.
	searches bool
	// filters are further query parameters, all of them validated by the
	// handler. A request with any other parameter is refused.
	filters []queryParam
	// self is a request about the caller: any valid management token, from the
	// system realm or a tenant, and no permission.
	self bool
	// sends adds the errors of sending a message.
	sends bool
	// limited adds the error of a rate limit.
	limited bool
	// systemOnly refuses callers that were not issued by the system realm, even
	// if they hold the permission.
	systemOnly bool
	// fullRights needs every tugra: permission besides permission: the change
	// decides where passwords and reset links go or who answers for a sign-in,
	// so it can take over any user (the escalation rule).
	fullRights bool
	// guarded takes the tenant's management lock first, for changes that check
	// the escalation rules.
	guarded bool
	// audit names the event recorded when the change is made or refused. Reads
	// are not recorded.
	audit  string
	handle func(*call) (any, error)
}

// queryParam documents one query parameter of a list.
type queryParam struct {
	name, doc string
	schema    map[string]any
}

// call is a request that is authorized.
type call struct {
	*API
	w      http.ResponseWriter
	r      *http.Request
	p      management.Principal
	tenant string
	// target is the id of what the change is about, if it is not a path
	// parameter. details are non-secret facts for the audit event.
	target  string
	details map[string]any
	// targetType replaces the type that the audit action names, if set.
	targetType string
	// failure marks the audit event of a change that answers as usual but did
	// nothing, with the reason.
	failure string
}

func (c *call) ctx() context.Context { return c.r.Context() }

func (c *call) param(name string) string { return c.r.PathValue(name) }

func (a *API) serve(rt route) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		tenant := r.PathValue("tenant")
		var (
			p  management.Principal
			ok bool
		)
		if rt.self {
			p, ok = a.auth.AuthorizeSelf(w, r, a.publicURL)
		} else {
			p, ok = a.auth.AuthorizeTenant(w, r, tenant, a.publicURL, rt.permission)
		}
		if !ok {
			return
		}
		c := &call{API: a, w: w, r: r, p: p, tenant: tenant}
		if tenant != "" {
			if !identity.WellFormedTenantID(tenant) {
				c.fail(directory.ErrNotFound)
				return
			}
			if _, err := directory.GetTenant(r.Context(), a.pool, tenant); err != nil {
				c.fail(err)
				return
			}
		}
		if rt.guarded {
			unlock, err := a.lock(r.Context(), tenant)
			if err != nil {
				c.fail(err)
				return
			}
			defer unlock()
		}
		var (
			body any
			err  error
		)
		switch {
		case rt.systemOnly && !p.System():
			err = errSystemRealm
		case rt.fullRights && p.MayHandleRole(directory.ManagementPermissions, nil) != nil:
			err = errFullRights
		default:
			body, err = rt.handle(c)
		}
		if err != nil {
			c.recordRefusal(rt, err)
			c.fail(err)
			return
		}
		if c.failure != "" {
			c.details = map[string]any{"reason": c.failure}
			c.record(rt, audit.Failure)
		} else {
			c.record(rt, audit.Success)
		}
		if body == nil {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(rt.status)
		if err := json.NewEncoder(w).Encode(body); err != nil {
			a.logger.Warn("cannot write the response", "error", err.Error())
		}
	}
}

// errSystemRealm is the refusal of a system-only endpoint. It is a system_only
// error like the one of the escalation rules.
var errSystemRealm error = systemRealmError{}

type systemRealmError struct{}

func (systemRealmError) Error() string { return "only a system administrator may do this" }

func (systemRealmError) Is(target error) bool { return target == management.ErrSystemOnly }

// errFullRights is the refusal of a change of a route with fullRights. It is an
// escalation error like the one of the rules for roles.
var errFullRights error = fullRightsError{}

type fullRightsError struct{}

func (fullRightsError) Error() string { return "changing this setting needs every tugra: permission" }

func (fullRightsError) Is(target error) bool { return target == management.ErrEscalation }

// errCommandLine refuses to reset the second factor of a system administrator,
// which only the command line of the binary does.
var errCommandLine = errors.New("the second factor of a user of the system realm is reset from the command line: tugra mfa reset <login>")

// commandLineError refuses something that only the command line of the binary
// does, with its own text.
type commandLineError string

func (e commandLineError) Error() string { return string(e) }

func (commandLineError) Is(target error) bool { return target == errCommandLine }

// lock takes the management lock of the tenant, or gives up after lockWait.
func (a *API) lock(ctx context.Context, tenant string) (unlock func(), err error) {
	ctx, cancel := context.WithTimeout(ctx, lockWait)
	defer cancel()
	select {
	case a.guards <- struct{}{}:
	case <-ctx.Done():
		return nil, errBusy
	}
	release, err := directory.LockManagement(ctx, a.pool, tenant)
	if err != nil {
		<-a.guards
		if errors.Is(err, context.DeadlineExceeded) && ctx.Err() != nil {
			return nil, errBusy
		}
		return nil, err
	}
	return func() { release(); <-a.guards }, nil
}

// targetParams names the path parameter that identifies the target of an action.
var targetParams = map[string]string{
	"tenant": "tenant", "settings": "tenant", "user": "user", "role": "role", "permission": "permission", "client": "client", "key": "tenant", "session": "session", "smtp": "tenant", "sms": "tenant", "ldap": "tenant", "saml_client": "client", "saml_key": "tenant", "invitation": "user", "idp": "provider", "identity": "identity", "pat": "token", "passkey": "passkey",
}

// record stores the audit event of a change. Reads have none.
func (c *call) record(rt route, outcome string) {
	if rt.audit == "" {
		return
	}
	targetType, _, _ := strings.Cut(rt.audit, ".")
	target := c.target
	if target == "" {
		target = c.param(targetParams[targetType])
	}
	if c.targetType != "" {
		targetType = c.targetType
	}
	realm := c.tenant
	if realm == "" {
		realm = directory.SystemTenant
		if rt.self && c.p.Realm != "" {
			// A request about the caller names no tenant: the realm of the
			// caller is the one.
			realm = c.p.Realm
		}
	}
	actor := audit.Actor{Type: audit.User, ID: c.p.Subject, Realm: c.p.Realm}
	if c.p.Client {
		actor.Type = audit.Client
	}
	details := c.details
	if c.p.Panel {
		// The change was made in the admin panel, with its session.
		details = maps.Clone(details)
		if details == nil {
			details = map[string]any{}
		}
		details["panel"] = true
	}
	if c.p.Token != "" {
		// The change was made with a personal access token.
		details = maps.Clone(details)
		if details == nil {
			details = map[string]any{}
		}
		details["via"], details["token"] = "pat", c.p.Token
	}
	c.audit.Record(c.ctx(), audit.Event{
		Tenant: realm, Action: rt.audit, Outcome: outcome, Actor: actor,
		Target: audit.Target{Type: targetType, ID: target}, Details: details,
	})
}

// recordRefusal records a change that the escalation rules refused, and a
// message that was not sent.
func (c *call) recordRefusal(rt route, err error) {
	if errors.Is(err, management.ErrEscalation) || errors.Is(err, management.ErrSystemOnly) || errors.Is(err, errCommandLine) {
		c.record(rt, audit.Denied)
		return
	}
	reason := ""
	var send *mail.SendError
	var limited *ratelimit.LimitedError
	switch {
	case errors.As(err, &send):
		reason = send.Reason
	case errors.As(err, &limited):
		reason = "rate_limited"
	case errors.Is(err, mail.ErrNotConfigured):
		reason = "not_configured"
	case errors.Is(err, mail.ErrNoRecipient), errors.Is(err, directory.ErrNoEmail):
		reason = "no_recipient"
	case phoneReason(err) != "":
		reason = phoneReason(err)
	case errors.Is(err, emailverify.ErrAlreadyVerified):
		reason = "already_verified"
	case errors.Is(err, invitation.ErrNotInvited):
		reason = "not_invited"
	default:
		return
	}
	c.details = map[string]any{"reason": reason}
	c.record(rt, audit.Failure)
}

type errorBody struct {
	Error       string `json:"error"`
	Description string `json:"error_description,omitempty"`
}

// fail answers with the status that err stands for. What the caller may learn
// is the input that is wrong or the rule that applies. Anything else is logged
// and answered with a plain server_error.
func (c *call) fail(err error) {
	status, body := http.StatusInternalServerError, errorBody{Error: "server_error"}
	var send *mail.SendError
	var smsSend *sms.SendError
	var limited *ratelimit.LimitedError
	switch {
	case errors.As(err, &send):
		status, body = http.StatusUnprocessableEntity, errorBody{"smtp_failed", send.Reason}
	case errors.As(err, &limited):
		status, body = http.StatusTooManyRequests, errorBody{Error: "rate_limited"}
		c.w.Header().Set("Retry-After", strconv.Itoa(limited.Seconds()))
	case errors.As(err, &smsSend):
		status, body = http.StatusUnprocessableEntity, errorBody{"sms_failed", smsSend.Reason}
	case errors.Is(err, mail.ErrNotConfigured):
		status, body = http.StatusConflict, errorBody{"smtp_not_configured", err.Error()}
	case errors.Is(err, sms.ErrNotConfigured):
		status, body = http.StatusConflict, errorBody{"sms_not_configured", err.Error()}
	case errors.Is(err, sms.ErrNoRecipient), errors.Is(err, phone.ErrNoPhone), errors.Is(err, phone.ErrAlreadyVerified):
		status, body = http.StatusConflict, errorBody{"conflict", err.Error()}
	case errors.Is(err, mail.ErrNoRecipient), errors.Is(err, directory.ErrNoEmail), errors.Is(err, emailverify.ErrAlreadyVerified), errors.Is(err, invitation.ErrNotInvited):
		status, body = http.StatusConflict, errorBody{"conflict", err.Error()}
	case errors.Is(err, directory.ErrInvalid):
		status, body = http.StatusBadRequest, errorBody{"invalid_request", err.Error()}
	case errors.Is(err, errCommandLine):
		status, body = http.StatusConflict, errorBody{"conflict", err.Error()}
	case errors.Is(err, enrolcode.ErrNoUser):
		status, body = http.StatusConflict, errorBody{"conflict", "the user is not active"}
	case errors.Is(err, directory.ErrNotFound), errors.Is(err, totp.ErrNoFactor), errors.Is(err, totp.ErrNoUser), errors.Is(err, passkey.ErrNotFound):
		status, body = http.StatusNotFound, errorBody{Error: "not_found"}
	case errors.Is(err, errNotForTokens):
		status, body = http.StatusForbidden, errorBody{"insufficient_permission", err.Error()}
	case errors.Is(err, directory.ErrExists), errors.Is(err, directory.ErrIdentifierTaken), errors.Is(err, directory.ErrTooManySecrets), errors.Is(err, directory.ErrPersonalTokensOff), errors.Is(err, directory.ErrTooManyTokens):
		status, body = http.StatusConflict, errorBody{"conflict", err.Error()}
	case errors.Is(err, directory.ErrLastSignInMethod):
		status, body = http.StatusConflict, errorBody{"last_sign_in_method", err.Error()}
	case errors.Is(err, directory.ErrLastAdmin):
		status, body = http.StatusConflict, errorBody{"last_administrator", err.Error()}
	case errors.Is(err, directory.ErrManaged):
		status, body = http.StatusConflict, errorBody{"managed_by_configuration", "managed by configuration"}
	case errors.Is(err, management.ErrEscalation):
		status, body = http.StatusForbidden, errorBody{"escalation", err.Error()}
	case errors.Is(err, errBusy):
		status, body = http.StatusServiceUnavailable, errorBody{Error: "busy"}
		c.w.Header().Set("Retry-After", retryAfter)
	case errors.Is(err, management.ErrSystemOnly):
		status, body = http.StatusForbidden, errorBody{"system_only", err.Error()}
	default:
		c.logger.Error("management request failed", "method", c.r.Method, "path", logsafe.Clean(c.r.URL.Path), "tenant", logsafe.Clean(c.tenant), "error", err.Error())
	}
	c.w.Header().Set("Content-Type", "application/json")
	c.w.WriteHeader(status)
	_ = json.NewEncoder(c.w).Encode(body)
}

func invalid(format string, args ...any) error {
	return fmt.Errorf("%w: %s", directory.ErrInvalid, fmt.Sprintf(format, args...))
}

// decode reads the JSON body of the request. Unknown fields are refused, so a
// misspelled field is not silently ignored.
func decode[T any](c *call) (T, error) {
	var v T
	if mt, _, err := mime.ParseMediaType(c.r.Header.Get("Content-Type")); err != nil || mt != "application/json" {
		return v, invalid("the Content-Type must be application/json")
	}
	raw, err := io.ReadAll(http.MaxBytesReader(c.w, c.r.Body, maxBody))
	if err != nil {
		return v, invalid("the body could not be read: %v", err)
	}
	if err := refuseNull(raw); err != nil {
		return v, err
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&v); err != nil {
		return v, invalid("the body is not the expected JSON document: %v", err)
	}
	if dec.More() {
		return v, invalid("the body has more than one JSON document")
	}
	return v, nil
}

// refuseNull refuses a body that is null: Go would read it as the empty value
// and the request would change everything to nothing.
func refuseNull(raw []byte) error {
	if bytes.Equal(bytes.TrimSpace(raw), []byte("null")) {
		return invalid("the body must be a JSON object, not null")
	}
	return nil
}

// pageOf reads limit and after from the query.
func (c *call) pageOf() (limit int, after string, err error) {
	q := c.r.URL.Query()
	limit = defaultLimit
	if s := q.Get("limit"); s != "" {
		if limit, err = strconv.Atoi(s); err != nil || limit < 1 || limit > maxLimit {
			return 0, "", invalid("limit is a number from 1 to %d", maxLimit)
		}
	}
	after = q.Get("after")
	// Every cursor is the key of an object: text without a NUL byte, which
	// PostgreSQL cannot compare with, and without bytes that are not UTF-8.
	if !utf8.ValidString(after) || strings.ContainsFunc(after, unicode.IsControl) {
		return 0, "", invalid("after is not a cursor of this list")
	}
	return limit, after, nil
}

// trim cuts items fetched with one more than limit, and returns the cursor of
// the next page if there is one.
func trim[T any](items []T, limit int, key func(T) string) ([]T, string) {
	if len(items) <= limit {
		return items, ""
	}
	return items[:limit], key(items[limit-1])
}

// searchOf reads the search text q from the query. Leading and trailing spaces
// do not count. The text must be valid and short: PostgreSQL refuses a NUL in
// a text, and a long text only makes the scan slower.
func (c *call) searchOf() (string, error) {
	q := strings.TrimSpace(c.r.URL.Query().Get("q"))
	if utf8.RuneCountInString(q) > maxSearch || !utf8.ValidString(q) || strings.ContainsFunc(q, unicode.IsControl) {
		return "", invalid("q is text of at most %d characters without control characters", maxSearch)
	}
	return q, nil
}

// userID reads a user id from the path.
func userID(s string) (pgtype.UUID, error) {
	var id pgtype.UUID
	if err := id.Scan(s); err != nil {
		return id, directory.ErrNotFound
	}
	return id, nil
}

func nonNil(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}

func secondsToDuration(s int64) time.Duration {
	const max = int64(1<<63-1) / int64(time.Second)
	if s > max || s < -max {
		return time.Duration(1<<63 - 1)
	}
	return time.Duration(s) * time.Second
}
