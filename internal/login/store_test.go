package login_test

import (
	"context"
	"errors"
	"log/slog"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/tugrahq/tugra/internal/db"
	"github.com/tugrahq/tugra/internal/dbtest"
	"github.com/tugrahq/tugra/internal/directory"
	"github.com/tugrahq/tugra/internal/login"
)

func newPool(t *testing.T) *pgxpool.Pool {
	t.Helper()
	ctx := context.Background()
	pool, err := db.Open(ctx, dbtest.New(t), slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	if err := db.Migrate(ctx, pool); err != nil {
		t.Fatal(err)
	}
	for _, tenant := range []string{"acme", "globex"} {
		if err := directory.CreateTenant(ctx, pool, tenant, tenant); err != nil {
			t.Fatal(err)
		}
	}
	for _, tenant := range []string{"acme", "globex"} {
		if err := directory.CreateClient(ctx, pool, tenant, directory.Client{ID: "app", Public: true, Grants: []string{directory.GrantAuthorizationCode}}); err != nil {
			t.Fatal(err)
		}
	}
	return pool
}

func TestStoreKeepsARequestUntilItIsTaken(t *testing.T) {
	ctx := context.Background()
	store := login.NewStore(newPool(t))
	id, err := store.Create(ctx, "acme", login.Request{ClientID: "app", LoginHint: "ada@acme.com", Data: []byte(`{"state":"s"}`)})
	if err != nil {
		t.Fatal(err)
	}
	if len(id) != 43 {
		t.Errorf("id %q has %d characters", id, len(id))
	}
	for i := 0; i < 2; i++ { // reading does not use it up
		got, err := store.Get(ctx, "acme", id)
		if err != nil || got.ClientID != "app" || got.LoginHint != "ada@acme.com" || string(got.Data) != `{"state":"s"}` {
			t.Fatalf("Get = %+v, %v", got, err)
		}
	}
	taken, err := store.Take(ctx, "acme", id)
	if err != nil || taken.ClientID != "app" || string(taken.Data) != `{"state":"s"}` {
		t.Fatalf("Take = %+v, %v", taken, err)
	}
	if _, err := store.Take(ctx, "acme", id); !errors.Is(err, login.ErrNotFound) {
		t.Errorf("a second Take returned %v", err)
	}
	if _, err := store.Get(ctx, "acme", id); !errors.Is(err, login.ErrNotFound) {
		t.Errorf("Get after Take returned %v", err)
	}
}

func TestStoreTakeWorksOnceAtTheSameMoment(t *testing.T) {
	ctx := context.Background()
	store := login.NewStore(newPool(t))
	id, err := store.Create(ctx, "acme", login.Request{ClientID: "app", Data: []byte("{}")})
	if err != nil {
		t.Fatal(err)
	}
	var wins atomic.Int32
	var wg sync.WaitGroup
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := store.Take(ctx, "acme", id); err == nil {
				wins.Add(1)
			}
		}()
	}
	wg.Wait()
	if wins.Load() != 1 {
		t.Fatalf("%d callers took the request", wins.Load())
	}
}

func TestStoreIsPerTenantAndOnlyKnowsGoodIDs(t *testing.T) {
	ctx := context.Background()
	store := login.NewStore(newPool(t))
	id, _ := store.Create(ctx, "acme", login.Request{ClientID: "app", Data: []byte("{}")})
	if _, err := store.Get(ctx, "globex", id); !errors.Is(err, login.ErrNotFound) {
		t.Errorf("another tenant read the request: %v", err)
	}
	if _, err := store.Take(ctx, "globex", id); !errors.Is(err, login.ErrNotFound) {
		t.Errorf("another tenant took the request: %v", err)
	}
	for _, bad := range []string{"", "short", id + "x", strings.Repeat("!", 43), strings.Repeat("A", 43)} {
		if _, err := store.Get(ctx, "acme", bad); !errors.Is(err, login.ErrNotFound) {
			t.Errorf("Get(%q) = %v", bad, err)
		}
	}
	// Still there for its own tenant.
	if _, err := store.Get(ctx, "acme", id); err != nil {
		t.Error(err)
	}
}

func TestStoreCreateChecksItsInput(t *testing.T) {
	ctx := context.Background()
	pool := newPool(t)
	store := login.NewStore(pool)
	for name, c := range map[string]struct {
		tenant string
		req    login.Request
	}{
		"the system realm": {directory.SystemTenant, login.Request{ClientID: "app", Data: []byte("{}")}},
		"no client":        {"acme", login.Request{Data: []byte("{}")}},
		"unknown client":   {"acme", login.Request{ClientID: "nope", Data: []byte("{}")}},
		"too much data":    {"acme", login.Request{ClientID: "app", Data: []byte(strings.Repeat("x", 9<<10))}},
		"long hint":        {"acme", login.Request{ClientID: "app", LoginHint: strings.Repeat("a", 400), Data: []byte("{}")}},
		"hint is not text": {"acme", login.Request{ClientID: "app", LoginHint: "\xff", Data: []byte("{}")}},
	} {
		if id, err := store.Create(ctx, c.tenant, c.req); err == nil {
			t.Errorf("%s: created %q", name, id)
		}
	}
	// Only the hash of the id is stored.
	id, err := store.Create(ctx, "acme", login.Request{ClientID: "app", Data: []byte("{}")})
	if err != nil {
		t.Fatal(err)
	}
	var found bool
	if err := pool.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM login_requests WHERE encode(id_hash, 'escape') = $1)`, id).Scan(&found); err != nil || found {
		t.Errorf("the id is stored: %v %v", found, err)
	}
}

func TestStoreForgetsExpiredRequestsAndRemovedClients(t *testing.T) {
	ctx := context.Background()
	pool := newPool(t)
	store := login.NewStore(pool)
	old, _ := store.Create(ctx, "acme", login.Request{ClientID: "app", Data: []byte("{}")})
	fresh, _ := store.Create(ctx, "globex", login.Request{ClientID: "app", Data: []byte("{}")})
	if _, err := pool.Exec(ctx, `UPDATE login_requests SET expires_at = now() - interval '1 second' WHERE tenant_id = 'acme'`); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Get(ctx, "acme", old); !errors.Is(err, login.ErrNotFound) {
		t.Errorf("an expired request was read: %v", err)
	}
	if _, err := store.Take(ctx, "acme", old); !errors.Is(err, login.ErrNotFound) {
		t.Errorf("an expired request was taken: %v", err)
	}
	if err := login.Purge(ctx, pool); err != nil {
		t.Fatal(err)
	}
	var n int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM login_requests`).Scan(&n); err != nil || n != 1 {
		t.Errorf("%d requests left after the purge: %v", n, err)
	}
	if err := directory.DeleteClient(ctx, pool, "globex", "app"); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Get(ctx, "globex", fresh); !errors.Is(err, login.ErrNotFound) {
		t.Errorf("the request outlived its client: %v", err)
	}
}

func TestStoreReportsADatabaseThatIsGone(t *testing.T) {
	ctx := context.Background()
	pool := newPool(t)
	store := login.NewStore(pool)
	id, err := store.Create(ctx, "acme", login.Request{ClientID: "app", Data: nil})
	if err != nil {
		t.Fatal(err)
	}
	pool.Close()
	if _, err := store.Create(ctx, "acme", login.Request{ClientID: "app"}); err == nil {
		t.Error("Create worked")
	}
	if _, err := store.Get(ctx, "acme", id); err == nil || errors.Is(err, login.ErrNotFound) {
		t.Errorf("Get returned %v", err)
	}
	if _, err := store.Take(ctx, "acme", id); err == nil || errors.Is(err, login.ErrNotFound) {
		t.Errorf("Take returned %v", err)
	}
	if err := login.Purge(ctx, pool); err == nil {
		t.Error("Purge worked")
	}
}
