package ratelimit_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"log/slog"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/tugrahq/tugra/internal/db"
	"github.com/tugrahq/tugra/internal/dbtest"
	"github.com/tugrahq/tugra/internal/directory"
	"github.com/tugrahq/tugra/internal/ratelimit"
)

var (
	ctx    = context.Background()
	secret = bytes.Repeat([]byte{3}, 32)
)

type fixture struct {
	pool    *pgxpool.Pool
	limiter *ratelimit.Limiter
}

func newFixture(t *testing.T) fixture {
	t.Helper()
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
	return fixture{pool, ratelimit.New(pool, secret)}
}

func (f fixture) exec(t *testing.T, query string) {
	t.Helper()
	if _, err := f.pool.Exec(ctx, query); err != nil {
		t.Fatal(err)
	}
}

// try makes an attempt and reports whether it was allowed.
func (f fixture) try(t *testing.T, tenant, login string, ip netip.Addr) (*ratelimit.Attempt, bool) {
	t.Helper()
	attempt, err := f.limiter.Begin(ctx, tenant, login, ip)
	var limited *ratelimit.LimitedError
	switch {
	case err == nil:
		return attempt, true
	case errors.As(err, &limited) && limited.RetryAfter > 0:
		return nil, false
	}
	t.Fatal(err)
	return nil, false
}

var none netip.Addr

func TestAccountIsLockedAfterFiveAttempts(t *testing.T) {
	f := newFixture(t)
	for i := 1; i <= 5; i++ {
		if _, ok := f.try(t, "acme", "ada@acme.com", none); !ok {
			t.Fatalf("attempt %d was refused", i)
		}
	}
	_, err := f.limiter.Begin(ctx, "acme", "ada@acme.com", none)
	var limited *ratelimit.LimitedError
	if !errors.As(err, &limited) || limited.RetryAfter < 14*time.Minute || limited.RetryAfter > 15*time.Minute {
		t.Fatalf("err = %v", err)
	}
	// The same account in other spellings and in other tenants.
	if _, ok := f.try(t, "acme", " ADA@acme.com ", none); ok {
		t.Error("another spelling of the login is not limited")
	}
	if _, ok := f.try(t, "globex", "ada@acme.com", none); !ok {
		t.Error("another tenant is limited")
	}
	if _, ok := f.try(t, "acme", "grace@acme.com", none); !ok {
		t.Error("another account is limited")
	}
}

func TestSuccessClearsTheAccountCounter(t *testing.T) {
	f := newFixture(t)
	for range 4 {
		f.try(t, "acme", "ada", none)
	}
	attempt, ok := f.try(t, "acme", "ada", none)
	if !ok {
		t.Fatal("the fifth attempt was refused")
	}
	if err := attempt.Succeeded(ctx); err != nil {
		t.Fatal(err)
	}
	for i := 1; i <= 5; i++ {
		if _, ok := f.try(t, "acme", "ada", none); !ok {
			t.Fatalf("attempt %d after the success was refused", i)
		}
	}
	if _, ok := f.try(t, "acme", "ada", none); ok {
		t.Error("the sixth attempt was allowed")
	}
}

func TestIPAddressIsLimitedAcrossAccounts(t *testing.T) {
	f := newFixture(t)
	ip := netip.MustParseAddr("203.0.113.7")
	for i := range 20 {
		if _, ok := f.try(t, "acme", "user"+string(rune('a'+i)), ip); !ok {
			t.Fatalf("attempt %d was refused", i+1)
		}
	}
	if _, ok := f.try(t, "acme", "someone-new", ip); ok {
		t.Error("the 21st attempt from one address was allowed")
	}
	if _, ok := f.try(t, "acme", "someone-new", netip.MustParseAddr("203.0.113.8")); !ok {
		t.Error("another address is limited")
	}
	if _, ok := f.try(t, "acme", "someone-new", none); !ok {
		t.Error("a request without an address is limited")
	}
}

func TestSuccessesDoNotFillTheIPAddress(t *testing.T) {
	f := newFixture(t)
	ip := netip.MustParseAddr("203.0.113.7")
	for i := range 50 {
		attempt, ok := f.try(t, "acme", "user"+string(rune('a'+i%26))+string(rune('a'+i/26)), ip)
		if !ok {
			t.Fatalf("sign-in %d from a shared address was refused", i+1)
		}
		if err := attempt.Succeeded(ctx); err != nil {
			t.Fatal(err)
		}
	}
}

func TestIPv6AddressesShareTheirPrefix(t *testing.T) {
	f := newFixture(t)
	for i := range 20 {
		f.try(t, "acme", "user"+string(rune('a'+i)), netip.MustParseAddr("2001:db8:1:2::"+string(rune('1'+i%9))))
	}
	if _, ok := f.try(t, "acme", "new", netip.MustParseAddr("2001:db8:1:2:ffff::1")); ok {
		t.Error("addresses of one /64 are not counted together")
	}
	if _, ok := f.try(t, "acme", "new", netip.MustParseAddr("2001:db8:1:3::1")); !ok {
		t.Error("another /64 is limited")
	}
	// An IPv4 address in IPv6 form is the same address.
	f2 := newFixture(t)
	for i := range 20 {
		f2.try(t, "acme", "user"+string(rune('a'+i)), netip.MustParseAddr("::ffff:203.0.113.9"))
	}
	if _, ok := f2.try(t, "acme", "new", netip.MustParseAddr("203.0.113.9")); ok {
		t.Error("the mapped form is counted apart")
	}
}

func TestLockEndsAndWindowsExpire(t *testing.T) {
	f := newFixture(t)
	for range 6 {
		f.try(t, "acme", "ada", none)
	}
	f.exec(t, "UPDATE rate_limits SET locked_until = now() - interval '1 second'")
	if _, ok := f.try(t, "acme", "ada", none); !ok {
		t.Error("the lock did not end")
	}

	for range 4 {
		f.try(t, "acme", "grace", none)
	}
	f.exec(t, "UPDATE rate_limits SET window_start = now() - interval '16 minutes'")
	for i := 1; i <= 5; i++ {
		if _, ok := f.try(t, "acme", "grace", none); !ok {
			t.Fatalf("attempt %d in a new window was refused", i)
		}
	}
}

func TestAttemptsWhileLockedDoNotExtendTheLock(t *testing.T) {
	f := newFixture(t)
	for range 6 {
		f.try(t, "acme", "ada", none)
	}
	var before time.Time
	if err := f.pool.QueryRow(ctx, "SELECT locked_until FROM rate_limits").Scan(&before); err != nil {
		t.Fatal(err)
	}
	for range 20 {
		f.try(t, "acme", "ada", none)
	}
	var after time.Time
	if err := f.pool.QueryRow(ctx, "SELECT locked_until FROM rate_limits").Scan(&after); err != nil {
		t.Fatal(err)
	}
	if !after.Equal(before) {
		t.Errorf("the lock moved from %v to %v", before, after)
	}
}

func TestConcurrentAttemptsCannotPassTheLimit(t *testing.T) {
	f := newFixture(t)
	var allowed atomic.Int32
	var wg sync.WaitGroup
	for range 60 {
		wg.Go(func() {
			if _, err := f.limiter.Begin(ctx, "acme", "ada", none); err == nil {
				allowed.Add(1)
			}
		})
	}
	wg.Wait()
	if allowed.Load() != 5 {
		t.Fatalf("%d concurrent attempts were allowed, want 5", allowed.Load())
	}
}

func TestTableHoldsNoReadableIdentifiers(t *testing.T) {
	f := newFixture(t)
	f.try(t, "acme", "ada@acme.com", netip.MustParseAddr("203.0.113.7"))
	rows, err := f.pool.Query(ctx, "SELECT key FROM rate_limits")
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	n := 0
	for rows.Next() {
		var key []byte
		if err := rows.Scan(&key); err != nil {
			t.Fatal(err)
		}
		if bytes.Contains(key, []byte("ada")) || bytes.Contains(key, []byte("203.0")) {
			t.Error("a key is readable")
		}
		n++
	}
	if n != 2 {
		t.Errorf("%d keys, want one for the account and one for the address", n)
	}
}

func TestUnknownTenant(t *testing.T) {
	f := newFixture(t)
	if _, err := f.limiter.Begin(ctx, "nobody", "ada", none); err == nil || errors.Is(err, context.Canceled) {
		t.Errorf("err = %v", err)
	}
}

func TestPurge(t *testing.T) {
	f := newFixture(t)
	count := func() int {
		var n int
		if err := f.pool.QueryRow(ctx, "SELECT count(*) FROM rate_limits").Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	f.try(t, "acme", "old", none)
	f.exec(t, "UPDATE rate_limits SET window_start = now() - interval '16 minutes'")
	f.try(t, "acme", "recent", none)
	for range 6 {
		f.try(t, "acme", "locked", none)
	}
	f.exec(t, "UPDATE rate_limits SET window_start = now() - interval '16 minutes' WHERE locked_until IS NOT NULL")
	if err := ratelimit.Purge(ctx, f.pool); err != nil || count() != 2 {
		t.Fatalf("%d rows after the first purge, want the recent and the locked one: %v", count(), err)
	}
	f.exec(t, "UPDATE rate_limits SET locked_until = now() - interval '1 second' WHERE locked_until IS NOT NULL")
	if err := ratelimit.Purge(ctx, f.pool); err != nil || count() != 1 {
		t.Fatalf("%d rows after the second purge, want the recent one: %v", count(), err)
	}
}

func TestKeysAreKeyedAndHoldNoPlainHash(t *testing.T) {
	f := newFixture(t)
	ip := netip.MustParseAddr("203.0.113.9")
	f.try(t, "acme", "ada@acme.com", ip)

	// The same secret finds the same counters, another secret does not.
	same := ratelimit.New(f.pool, secret)
	other := ratelimit.New(f.pool, bytes.Repeat([]byte{4}, 32))
	for i := 0; i < 4; i++ {
		if _, err := same.Begin(ctx, "acme", "ada@acme.com", none); err != nil {
			t.Fatalf("attempt %d with the same secret: %v", i+2, err)
		}
	}
	if _, err := same.Begin(ctx, "acme", "ada@acme.com", none); err == nil {
		t.Fatal("the same secret does not share the account counter")
	}
	if _, err := other.Begin(ctx, "acme", "ada@acme.com", none); err != nil {
		t.Fatalf("another secret shares the account counter: %v", err)
	}

	// No stored key is the unsalted hash of the login or the address.
	plain := [][]byte{}
	for _, in := range []string{"account\x00ada@acme.com", "ip\x00203.0.113.9"} {
		sum := sha256.Sum256([]byte(in))
		plain = append(plain, sum[:])
	}
	rows, err := f.pool.Query(ctx, "SELECT key FROM rate_limits")
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	for rows.Next() {
		var k []byte
		if err := rows.Scan(&k); err != nil {
			t.Fatal(err)
		}
		for _, p := range plain {
			if bytes.Equal(k, p) {
				t.Fatal("a counter key is an unsalted hash")
			}
		}
	}
}
