// Package scim serves SCIM 2.0 (RFC 7643 and 7644) below /t/{tenant}/scim/v2, so
// that an identity source such as Entra ID or Okta can create, change and
// deactivate the users of a tenant.
//
// A request carries the access token of a client of the tenant, issued for the
// management audience. The permissions tugra:scim:read and tugra:scim:write
// decide what it may do, and the escalation rules of the management API apply
// to everything it changes. Answers have the SCIM media type and the SCIM error
// schema.
package scim

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"mime"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/tugrahq/tugra/internal/audit"
	"github.com/tugrahq/tugra/internal/directory"
	"github.com/tugrahq/tugra/internal/identity"
	"github.com/tugrahq/tugra/internal/logsafe"
	"github.com/tugrahq/tugra/internal/management"
	"github.com/tugrahq/tugra/internal/notice"
)

// The permissions of the endpoint.
const (
	PermissionRead  = "tugra:scim:read"
	PermissionWrite = "tugra:scim:write"
)

const (
	basePath     = "/t/{tenant}/scim/v2"
	contentType  = "application/scim+json"
	maxBody      = 1 << 20
	defaultCount = 100
	// MaxCount is the most resources that a list returns.
	MaxCount = 200
	// maxStartIndex keeps the offset of a page within what a database serves.
	maxStartIndex = 10_000_000
	maxOperations = 1000
	// lockWait is how long a change waits for the management lock.
	lockWait = 15 * time.Second
)

// Schema URNs.
const (
	SchemaUser         = "urn:ietf:params:scim:schemas:core:2.0:User"
	SchemaGroup        = "urn:ietf:params:scim:schemas:core:2.0:Group"
	schemaList         = "urn:ietf:params:scim:api:messages:2.0:ListResponse"
	schemaPatch        = "urn:ietf:params:scim:api:messages:2.0:PatchOp"
	schemaError        = "urn:ietf:params:scim:api:messages:2.0:Error"
	schemaConfig       = "urn:ietf:params:scim:schemas:core:2.0:ServiceProviderConfig"
	schemaResourceType = "urn:ietf:params:scim:schemas:core:2.0:ResourceType"
	schemaSchema       = "urn:ietf:params:scim:schemas:core:2.0:Schema"
)

// Options are what the endpoint needs.
type Options struct {
	Pool          *pgxpool.Pool
	Authenticator *management.Authenticator
	// PublicURL is TUGRA_PUBLIC_URL: the locations in answers are built from it,
	// never from the request.
	PublicURL string
	Audit     *audit.Recorder
	Logger    *slog.Logger
	// Invite sends the user a link to choose a password. It may be nil, and a
	// failure is not the client's: the user is created all the same.
	Invite func(ctx context.Context, tenant string, user directory.User) error
	// Notices tells users of a new email address. It may be nil.
	Notices *notice.Notifier
	// Observe counts an operation: the resource (user, group, discovery), the
	// operation and the result. It may be nil.
	Observe func(resource, operation, result string)
}

// Server is the SCIM endpoint.
type Server struct {
	o Options
	// guards limits the changes that wait for the management lock, as in the
	// management API: each pins a connection while it waits, and the one that
	// holds the lock needs another.
	guards chan struct{}
}

// New returns the SCIM endpoint.
func New(o Options) *Server {
	return &Server{o: o, guards: make(chan struct{}, max(1, int(o.Pool.Config().MaxConns)/2))}
}

type route struct {
	method, path, resource, operation string
	permission                        string
	// guarded takes the management lock of the tenant, for changes that check
	// the escalation rules against what they read.
	guarded bool
	handle  func(*call) (status int, body any, err error)
}

// Handler serves the routes below /t/{tenant}/scim/v2/.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	for _, rt := range s.routes() {
		mux.HandleFunc(rt.method+" "+basePath+rt.path, s.serve(rt))
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Every answer of the endpoint, also the one of the router, is SCIM.
		w.Header().Set("Cache-Control", "no-store")
		if _, pattern := mux.Handler(r); pattern == "" {
			writeError(w, newError(http.StatusNotFound, "", "there is no such endpoint"))
			return
		}
		mux.ServeHTTP(w, r)
	})
}

func (s *Server) routes() []route {
	const users, user, groups, group = "/Users", "/Users/{id}", "/Groups", "/Groups/{id}"
	return []route{
		{method: "GET", path: "/ServiceProviderConfig", resource: "discovery", operation: "get", permission: PermissionRead, handle: (*call).serviceProviderConfig},
		{method: "GET", path: "/ResourceTypes", resource: "discovery", operation: "list", permission: PermissionRead, handle: (*call).resourceTypes},
		{method: "GET", path: "/ResourceTypes/{id}", resource: "discovery", operation: "get", permission: PermissionRead, handle: (*call).resourceType},
		{method: "GET", path: "/Schemas", resource: "discovery", operation: "list", permission: PermissionRead, handle: (*call).schemas},
		{method: "GET", path: "/Schemas/{id}", resource: "discovery", operation: "get", permission: PermissionRead, handle: (*call).schema},

		{method: "GET", path: users, resource: "user", operation: "list", permission: PermissionRead, handle: (*call).listUsers},
		{method: "POST", path: users, resource: "user", operation: "create", permission: PermissionWrite, handle: (*call).createUser},
		{method: "GET", path: user, resource: "user", operation: "get", permission: PermissionRead, handle: (*call).getUser},
		{method: "PUT", path: user, resource: "user", operation: "replace", permission: PermissionWrite, guarded: true, handle: (*call).replaceUser},
		{method: "PATCH", path: user, resource: "user", operation: "patch", permission: PermissionWrite, guarded: true, handle: (*call).patchUser},
		{method: "DELETE", path: user, resource: "user", operation: "delete", permission: PermissionWrite, guarded: true, handle: (*call).deleteUser},

		{method: "GET", path: groups, resource: "group", operation: "list", permission: PermissionRead, handle: (*call).listGroups},
		{method: "POST", path: groups, resource: "group", operation: "create", permission: PermissionWrite, guarded: true, handle: (*call).createGroup},
		{method: "GET", path: group, resource: "group", operation: "get", permission: PermissionRead, handle: (*call).getGroup},
		{method: "PUT", path: group, resource: "group", operation: "replace", permission: PermissionWrite, guarded: true, handle: (*call).replaceGroup},
		{method: "PATCH", path: group, resource: "group", operation: "patch", permission: PermissionWrite, guarded: true, handle: (*call).patchGroup},
		{method: "DELETE", path: group, resource: "group", operation: "delete", permission: PermissionWrite, guarded: true, handle: (*call).deleteGroup},
	}
}

// call is a request that is authorized.
type call struct {
	*Server
	w      http.ResponseWriter
	r      *http.Request
	tenant string
	p      management.Principal
	// resource and operation name the route, for the metrics.
	resource, operation string
}

func (c *call) ctx() context.Context { return c.r.Context() }

func (s *Server) serve(rt route) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		tenant := r.PathValue("tenant")
		c := &call{Server: s, w: w, r: r, tenant: tenant, resource: rt.resource, operation: rt.operation}
		status, body, err := c.run(rt)
		if err != nil {
			e := c.asError(err)
			s.count(rt, e.status)
			writeError(w, e)
			return
		}
		s.count(rt, status)
		if body == nil {
			w.WriteHeader(status)
			return
		}
		w.Header().Set("Content-Type", contentType)
		w.WriteHeader(status)
		if err := json.NewEncoder(w).Encode(body); err != nil {
			s.o.Logger.Warn("cannot write the response", "error", err.Error())
		}
	}
}

func (s *Server) count(rt route, status int) {
	if s.o.Observe == nil {
		return
	}
	result := "error"
	switch {
	case status < 300:
		result = "success"
	case status == http.StatusBadRequest:
		result = "invalid"
	case status == http.StatusUnauthorized || status == http.StatusForbidden:
		result = "denied"
	case status == http.StatusNotFound:
		result = "not_found"
	case status == http.StatusConflict:
		result = "conflict"
	}
	s.o.Observe(rt.resource, rt.operation, result)
}

// run authenticates the request and calls the handler.
func (c *call) run(rt route) (int, any, error) {
	// The tenant id of the path is not trusted before it is checked: a tenant
	// that does not exist, and the system realm, have no SCIM endpoint. The
	// answer is the one of a bad token, so that it tells nothing more than
	// the discovery documents do.
	if identity.TenantID(c.tenant) != nil {
		return 0, nil, management.ErrUnauthenticated
	}
	if _, err := directory.GetTenant(c.ctx(), c.o.Pool, c.tenant); err != nil {
		if errors.Is(err, directory.ErrNotFound) {
			return 0, nil, management.ErrUnauthenticated
		}
		return 0, nil, err
	}
	p, err := c.o.Authenticator.AuthorizeSCIM(c.r, c.tenant, c.o.PublicURL, rt.permission)
	if err != nil {
		return 0, nil, err
	}
	c.p = p
	if rt.guarded {
		unlock, err := c.lock()
		if err != nil {
			return 0, nil, err
		}
		defer unlock()
	}
	return rt.handle(c)
}

var errBusy = errors.New("too many changes at once")

func (c *call) lock() (unlock func(), err error) {
	ctx, cancel := context.WithTimeout(c.ctx(), lockWait)
	defer cancel()
	select {
	case c.guards <- struct{}{}:
	case <-ctx.Done():
		return nil, errBusy
	}
	release, err := directory.LockManagement(ctx, c.o.Pool, c.tenant)
	if err != nil {
		<-c.guards
		if errors.Is(err, context.DeadlineExceeded) && ctx.Err() != nil {
			return nil, errBusy
		}
		return nil, err
	}
	return func() { release(); <-c.guards }, nil
}

// Error is an answer of the SCIM error schema.
type Error struct {
	status   int
	scimType string
	detail   string
	// retryAfter is the seconds to wait, if the client should wait.
	retryAfter string
	// challenge asks for a token.
	challenge bool
	// denied marks a change that the escalation rules refused.
	denied bool
}

func (e *Error) Error() string { return e.detail }

func newError(status int, scimType, detail string) *Error {
	return &Error{status: status, scimType: scimType, detail: detail}
}

// invalid is a request that the client has to correct.
func invalid(scimType, format string, args ...any) *Error {
	return newError(http.StatusBadRequest, scimType, fmt.Sprintf(format, args...))
}

// asError turns what a handler returned into the answer. What the client may
// learn is the input that is wrong or the rule that applies. Anything else is
// logged and answered with a plain server error.
func (c *call) asError(err error) *Error {
	var scimErr *Error
	switch {
	case errors.As(err, &scimErr):
		return scimErr
	case errors.Is(err, management.ErrUnauthenticated):
		e := newError(http.StatusUnauthorized, "", "no valid token")
		e.challenge = true
		return e
	case errors.Is(err, management.ErrForbidden):
		return newError(http.StatusForbidden, "", "the client lacks the permission")
	case errors.Is(err, management.ErrEscalation):
		e := newError(http.StatusForbidden, "", err.Error())
		e.denied = true
		return e
	case errors.Is(err, errBusy):
		e := newError(http.StatusServiceUnavailable, "", "too many changes at once; try again")
		e.retryAfter = "5"
		return e
	case errors.Is(err, directory.ErrNotFound):
		return newError(http.StatusNotFound, "", "the resource does not exist")
	case errors.Is(err, directory.ErrIdentifierTaken):
		return newError(http.StatusConflict, "uniqueness", "the userName, the email address or the externalId is in use already")
	case errors.Is(err, directory.ErrManaged):
		return newError(http.StatusBadRequest, "mutability", "the object is managed by the configuration file")
	case errors.Is(err, directory.ErrExists):
		return newError(http.StatusConflict, "uniqueness", "the resource exists already")
	case errors.Is(err, directory.ErrInvalid):
		return invalid("invalidValue", "%s", strings.TrimPrefix(err.Error(), directory.ErrInvalid.Error()+": "))
	}
	c.o.Logger.Error("scim request failed", "method", c.r.Method, "path", logsafe.Clean(c.r.URL.Path), "tenant", logsafe.Clean(c.tenant), "error", err.Error())
	return newError(http.StatusInternalServerError, "", "server error")
}

type errorBody struct {
	Schemas  []string `json:"schemas"`
	Status   string   `json:"status"`
	ScimType string   `json:"scimType,omitempty"`
	Detail   string   `json:"detail,omitempty"`
}

func writeError(w http.ResponseWriter, e *Error) {
	w.Header().Set("Content-Type", contentType)
	if e.challenge {
		w.Header().Set("WWW-Authenticate", `Bearer realm="tugra"`)
	}
	if e.retryAfter != "" {
		w.Header().Set("Retry-After", e.retryAfter)
	}
	w.WriteHeader(e.status)
	_ = json.NewEncoder(w).Encode(errorBody{Schemas: []string{schemaError}, Status: strconv.Itoa(e.status), ScimType: e.scimType, Detail: e.detail})
}

// decode reads the JSON body of the request. Both SCIM media types are
// accepted. Unknown attributes are ignored: an identity source sends many that
// Tugra does not store.
func decode[T any](c *call, v *T) error {
	if mt, _, err := mime.ParseMediaType(c.r.Header.Get("Content-Type")); err != nil || mt != contentType && mt != "application/json" {
		return invalid("invalidSyntax", "the Content-Type must be application/scim+json or application/json")
	}
	raw, err := io.ReadAll(http.MaxBytesReader(c.w, c.r.Body, maxBody))
	if err != nil {
		return invalid("invalidSyntax", "the body could not be read")
	}
	if err := json.Unmarshal(raw, v); err != nil {
		return invalid("invalidSyntax", "the body is not the expected JSON document: %s", jsonProblem(err))
	}
	return nil
}

// jsonProblem says what is wrong with a document without repeating its text.
func jsonProblem(err error) string {
	var typeErr *json.UnmarshalTypeError
	if errors.As(err, &typeErr) {
		return "the value of " + logsafe.Clean(typeErr.Field) + " has the wrong type"
	}
	return "it is not valid JSON"
}

// location is the address of a resource.
func (c *call) location(kind, id string) string {
	return c.o.PublicURL + "/t/" + c.tenant + "/scim/v2/" + kind + "/" + url.PathEscape(id)
}

// record stores the audit event of a change.
func (c *call) record(action, outcome string, target audit.Target, details map[string]any) {
	c.o.Audit.Record(c.ctx(), audit.Event{
		Tenant: c.tenant, Action: action, Outcome: outcome,
		Actor:  audit.Actor{Type: audit.SCIM, ID: c.p.Subject, Realm: c.tenant},
		Target: target, Details: details,
	})
}

// userID reads the id of a user from the path. A path that is no id names no
// user.
func userID(s string) (pgtype.UUID, error) {
	var id pgtype.UUID
	if err := id.Scan(s); err != nil {
		return id, directory.ErrNotFound
	}
	return id, nil
}
