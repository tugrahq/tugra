package signin_test

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/tugrahq/tugra/internal/db"
	"github.com/tugrahq/tugra/internal/dbtest"
	"github.com/tugrahq/tugra/internal/directory"
	"github.com/tugrahq/tugra/internal/encrypt"
	"github.com/tugrahq/tugra/internal/password"
	"github.com/tugrahq/tugra/internal/ratelimit"
	"github.com/tugrahq/tugra/internal/signin"
)

type authFixture struct {
	pool *pgxpool.Pool
	auth *signin.Authenticator
}

func newAuthFixture(t *testing.T) authFixture {
	t.Helper()
	ctx := context.Background()
	discard := slog.New(slog.DiscardHandler)
	pool, err := db.Open(ctx, dbtest.New(t), discard)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	if err := db.Migrate(ctx, pool); err != nil {
		t.Fatal(err)
	}
	if err := directory.CreateTenant(ctx, pool, "acme", "Acme"); err != nil {
		t.Fatal(err)
	}
	if _, err := directory.CreateUser(ctx, pool, "acme", directory.NewUser{Profile: directory.Profile{Email: "ada@acme.com"}, Password: "correct horse battery"}); err != nil {
		t.Fatal(err)
	}
	box, err := encrypt.New(make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	return authFixture{pool, signin.NewAuthenticator(pool, ratelimit.New(pool, box.Derive("ratelimit")), discard)}
}

// Past the budget for logins that are no account, a sign-in with such a login
// gets the answer of a wrong password without a hash, and a known account is not
// affected.
func TestSignInsOfNoAccountAreWithinABudgetBeforeTheHash(t *testing.T) {
	f := newAuthFixture(t)
	ctx := context.Background()
	ip := func(i int) netip.Addr { return netip.MustParseAddr(fmt.Sprintf("192.0.2.%d", i)) }
	_ = directory.Decoy(ctx, "warm up") // the decoy is made once, on first use
	before := password.Computed()
	if _, err := f.auth.Authenticate(ctx, "acme", "nobody@acme.com", "x password", ip(1)); !errors.Is(err, signin.ErrBadCredentials) {
		t.Fatal(err)
	}
	if got := password.Computed() - before; got != 1 {
		t.Fatalf("the first attempt computed %d hashes", got)
	}
	_ = f.auth.Reject(ctx, "x password", ip(6)) // the counters of the system realm exist now
	// The budget of the realm is used up.
	if _, err := f.pool.Exec(ctx, "UPDATE rate_limits SET attempts = 600 WHERE window_seconds = 60"); err != nil {
		t.Fatal(err)
	}
	before = password.Computed()
	start := time.Now()
	if _, err := f.auth.Authenticate(ctx, "acme", "other@acme.com", "x password", ip(2)); !errors.Is(err, signin.ErrBadCredentials) {
		t.Fatalf("over the budget: %v", err)
	}
	if got := password.Computed() - before; got != 0 {
		t.Errorf("over the budget, %d hashes were computed", got)
	}
	if time.Since(start) < 4*time.Millisecond {
		t.Errorf("the answer came after %s, too fast to look like a hash", time.Since(start))
	}
	// The same for the realm that does not exist.
	before = password.Computed()
	if err := f.auth.Reject(ctx, "x password", ip(3)); !errors.Is(err, signin.ErrBadCredentials) || password.Computed() != before {
		t.Errorf("an unknown realm over the budget: %v", err)
	}
	// A known account signs in, and a wrong password of it is checked.
	if _, err := f.auth.Authenticate(ctx, "acme", "ada@acme.com", "correct horse battery", ip(4)); err != nil {
		t.Errorf("a known account over the budget: %v", err)
	}
	before = password.Computed()
	if _, err := f.auth.Authenticate(ctx, "acme", "ada@acme.com", "a wrong password", ip(5)); !errors.Is(err, signin.ErrBadCredentials) || password.Computed()-before != 1 {
		t.Errorf("a wrong password of a known account: %v", err)
	}
}

// A flood of sign-ins for logins that are no account, from many addresses,
// still signs a known account in, and refusals for want of capacity cost the callers who were
// refused their attempts.
func TestFloodOfUnknownLoginsDoesNotStarveAKnownAccount(t *testing.T) {
	f := newAuthFixture(t)
	ctx := context.Background()
	var wg sync.WaitGroup
	var mu sync.Mutex
	busy, wrong := 0, 0
	for i := range 700 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			addr := netip.MustParseAddr(fmt.Sprintf("10.1.%d.%d", i/250, i%250+1))
			err := f.auth.Reject(ctx, "x password", addr)
			var limited *ratelimit.LimitedError
			mu.Lock()
			defer mu.Unlock()
			switch {
			case errors.As(err, &limited) && limited.Busy && limited.RetryAfter > 0:
				busy++
			case errors.Is(err, signin.ErrBadCredentials):
				wrong++
			default:
				t.Errorf("unexpected: %v", err)
			}
		}()
	}
	time.Sleep(300 * time.Millisecond) // the flood is queued
	start := time.Now()
	_, err := f.auth.Authenticate(ctx, "acme", "ada@acme.com", "correct horse battery", netip.MustParseAddr("203.0.113.5"))
	took := time.Since(start)
	if err != nil {
		t.Errorf("the known account during the flood: %v after %s", err, took)
	}
	wg.Wait()
	t.Logf("flood: %d answered, %d busy; known account took %s", wrong, busy, took)
	if busy == 0 {
		t.Error("nothing was refused as busy, so the wait is not bounded")
	}
	// A refusal for want of capacity cost the caller nothing: its address has
	// not used any attempt.
	var spent int
	if err := f.pool.QueryRow(ctx, "SELECT COALESCE(MAX(attempts), 0) FROM rate_limits WHERE window_seconds = 900").Scan(&spent); err != nil {
		t.Fatal(err)
	}
	if spent > 1 {
		t.Errorf("an address used %d attempts", spent)
	}
}

// Wrong passwords from many addresses lock the account for strangers, but not
// for an address that signed in to it before, and that address is still bound by
// the limit of one source.
func TestAccountLockedByManySourcesStillOpensForAKnownSource(t *testing.T) {
	f := newAuthFixture(t)
	ctx := context.Background()
	home := netip.MustParseAddr("203.0.113.9")
	if _, err := f.auth.Authenticate(ctx, "acme", "ada@acme.com", "correct horse battery", home); err != nil {
		t.Fatal(err)
	}
	for i := range 100 {
		_, _ = f.auth.Authenticate(ctx, "acme", "ada@acme.com", "wrong password!", netip.MustParseAddr(fmt.Sprintf("198.51.100.%d", i+1)))
	}
	var limited *ratelimit.LimitedError
	if _, err := f.auth.Authenticate(ctx, "acme", "ada@acme.com", "correct horse battery", netip.MustParseAddr("192.0.2.77")); !errors.As(err, &limited) {
		t.Fatalf("a stranger with the right password while the account is locked: %v", err)
	}
	if _, err := f.auth.Authenticate(ctx, "acme", "ada@acme.com", "correct horse battery", home); err != nil {
		t.Fatalf("the known source: %v", err)
	}
	for range ratelimit.SignIn.User.Max {
		_, _ = f.auth.Authenticate(ctx, "acme", "ada@acme.com", "wrong password!", home)
	}
	if _, err := f.auth.Authenticate(ctx, "acme", "ada@acme.com", "correct horse battery", home); !errors.As(err, &limited) {
		t.Fatalf("the known source after its own limit: %v", err)
	}
}
