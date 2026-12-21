// Package login serves the built-in sign-in page.
//
// The authorization endpoint plugs in at two places. When the browser has no
// single sign-on session, or has to sign in again, the endpoint calls
// Store.Create with the request it validated and redirects the browser to the
// page, which is Path below the issuer, with the id as the "request" parameter.
// After a sign-in that worked, the page has established the session and its
// cookie, and calls Options.Continue, which is the endpoint: it issues the code
// and redirects to the application. Without a Continue the pages answer "not
// available", so nobody types a password into a page that goes nowhere.
package login

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"time"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/tugrahq/tugra/internal/db/dbgen"
	"github.com/tugrahq/tugra/internal/directory"
)

const (
	// RequestTTL is how long a user has to sign in after the authorization
	// endpoint sent the browser to the page.
	RequestTTL = 15 * time.Minute

	idBytes = 32
	maxData = 8 << 10
	maxHint = 320
)

// ErrNotFound is returned for a request that is unknown, expired, used or of
// another tenant. The cases are not told apart.
var ErrNotFound = errors.New("the sign-in request is unknown or has expired")

// Request is an authorization request that waits for a sign-in.
type Request struct {
	ClientID string
	// LoginHint is shown in the login field. It is the hint of the application
	// and not checked: the user may change it.
	LoginHint string
	// Data is what the authorization endpoint needs to go on, for example the
	// validated parameters. The page does not read it. It is stored as it is and
	// can be read by the browser's owner, so it holds no secret.
	Data []byte
}

// Store keeps the requests that wait for a sign-in.
type Store struct {
	pool *pgxpool.Pool
}

// NewStore returns a Store on pool.
func NewStore(pool *pgxpool.Pool) *Store {
	return &Store{pool: pool}
}

// Create stores the request for RequestTTL and returns its id, which is
// random and 256 bits long. Send the browser to Path with the id as the
// "request" parameter. It refuses the system realm, which has no sign-in page.
func (s *Store) Create(ctx context.Context, tenant string, req Request) (string, error) {
	switch {
	case tenant == "" || tenant == directory.SystemTenant:
		return "", errors.New("login: the tenant has no sign-in page")
	case req.ClientID == "":
		return "", errors.New("login: a client is required")
	case len(req.Data) > maxData:
		return "", errors.New("login: the request data is too large")
	case len(req.LoginHint) > maxHint || !utf8.ValidString(req.LoginHint):
		return "", errors.New("login: the login hint is not valid")
	}
	id := newID()
	err := dbgen.New(s.pool).AddLoginRequest(ctx, dbgen.AddLoginRequestParams{
		TenantID: tenant, IDHash: hash(id), ClientID: req.ClientID, LoginHint: req.LoginHint, Data: nonNil(req.Data), TtlSeconds: RequestTTL.Seconds(),
	})
	if err != nil {
		return "", fmt.Errorf("login: store the request: %w", err)
	}
	return id, nil
}

// Get returns the request without using it up. The page does this when it is
// shown, and for a sign-in that fails.
func (s *Store) Get(ctx context.Context, tenant, id string) (Request, error) {
	h, ok := parse(id)
	if !ok {
		return Request{}, ErrNotFound
	}
	return s.getRef(ctx, tenant, h)
}

// getRef is Get for the hash of an id.
func (s *Store) getRef(ctx context.Context, tenant string, h []byte) (Request, error) {
	row, err := dbgen.New(s.pool).GetLoginRequest(ctx, dbgen.GetLoginRequestParams{TenantID: tenant, IDHash: h})
	if errors.Is(err, pgx.ErrNoRows) {
		return Request{}, ErrNotFound
	}
	if err != nil {
		return Request{}, fmt.Errorf("login: read the request: %w", err)
	}
	return Request{ClientID: row.ClientID, LoginHint: row.LoginHint, Data: row.Data}, nil
}

// Take uses the request up. Of any number of calls with the same id, also at the
// same moment and on different replicas, one succeeds.
func (s *Store) Take(ctx context.Context, tenant, id string) (Request, error) {
	h, ok := parse(id)
	if !ok {
		return Request{}, ErrNotFound
	}
	return s.takeRef(ctx, tenant, h)
}

// takeRef is Take for the hash of an id. The second step of a sign-in keeps
// the hash and not the id, as it is stored for no longer than the request.
func (s *Store) takeRef(ctx context.Context, tenant string, h []byte) (Request, error) {
	row, err := dbgen.New(s.pool).TakeLoginRequest(ctx, dbgen.TakeLoginRequestParams{TenantID: tenant, IDHash: h})
	if errors.Is(err, pgx.ErrNoRows) {
		return Request{}, ErrNotFound
	}
	if err != nil {
		return Request{}, fmt.Errorf("login: take the request: %w", err)
	}
	return Request{ClientID: row.ClientID, LoginHint: row.LoginHint, Data: row.Data}, nil
}

// Purge deletes the requests that expired.
func Purge(ctx context.Context, pool *pgxpool.Pool) error {
	if _, err := dbgen.New(pool).PurgeLoginRequests(ctx); err != nil {
		return fmt.Errorf("login: purge: %w", err)
	}
	return nil
}

func nonNil(b []byte) []byte {
	if b == nil {
		return []byte{}
	}
	return b
}

// newID returns a random id. It is long and random, so a plain SHA-256 hash is
// enough to store.
func newID() string {
	b := make([]byte, idBytes)
	_, _ = rand.Read(b) // never fails since Go 1.24
	return base64.RawURLEncoding.EncodeToString(b)
}

// parse returns the hash of an id of the form that newID makes, and false for
// anything else, so that garbage never reaches the database.
func parse(id string) ([]byte, bool) {
	if len(id) != base64.RawURLEncoding.EncodedLen(idBytes) {
		return nil, false
	}
	raw, err := base64.RawURLEncoding.Strict().DecodeString(id)
	if err != nil || len(raw) != idBytes {
		return nil, false
	}
	return hash(id), true
}

func hash(id string) []byte {
	sum := sha256.Sum256([]byte(id))
	return sum[:]
}
