package ratelimit_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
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
	if n != 3 {
		t.Errorf("%d keys, want one for the address, one for the account and one for the account at the address", n)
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

func (f fixture) allow(t *testing.T, p ratelimit.Purpose, tenant string, s ratelimit.Subjects) (*ratelimit.Attempt, *ratelimit.LimitedError) {
	t.Helper()
	attempt, err := f.limiter.Allow(ctx, p, tenant, s)
	var limited *ratelimit.LimitedError
	if errors.As(err, &limited) {
		return nil, limited
	}
	if err != nil {
		t.Fatal(err)
	}
	return attempt, nil
}

func TestPurposesAreIndependent(t *testing.T) {
	f := newFixture(t)
	ip := netip.MustParseAddr("203.0.113.7")
	// Reset requests for one address and from one source, until they are refused.
	reset := ratelimit.Subjects{User: "ada@acme.com", Address: "ada@acme.com", Source: ip}
	for range 10 {
		_, _ = f.allow(t, ratelimit.PasswordReset, "acme", reset)
	}
	if _, limited := f.allow(t, ratelimit.PasswordReset, "acme", reset); limited == nil {
		t.Fatal("reset requests are not limited")
	}
	// Signing in as the same account from the same address is not affected.
	for i := 1; i <= 5; i++ {
		if _, ok := f.try(t, "acme", "ada@acme.com", ip); !ok {
			t.Fatalf("sign-in %d was refused after reset requests", i)
		}
	}
	// And the other way round: a locked account can still ask for a reset.
	if _, ok := f.try(t, "acme", "ada@acme.com", ip); ok {
		t.Fatal("sign-in is not limited")
	}
	other := ratelimit.Subjects{Address: "grace@acme.com", Source: netip.MustParseAddr("203.0.113.8")}
	if _, limited := f.allow(t, ratelimit.PasswordReset, "acme", other); limited != nil {
		t.Error("a locked sign-in account blocks reset requests")
	}
	// Two purposes with the same limits do not share counters either.
	for range 3 {
		_, _ = f.allow(t, ratelimit.PasswordReset, "acme", ratelimit.Subjects{Address: "x@acme.com"})
	}
	if _, limited := f.allow(t, ratelimit.PasswordReset, "acme", ratelimit.Subjects{Address: "x@acme.com"}); limited == nil {
		t.Error("the address is not limited")
	}
	if _, limited := f.allow(t, ratelimit.EmailVerification, "acme", ratelimit.Subjects{Address: "x@acme.com"}); limited != nil {
		t.Error("verification shares counters with reset")
	}
}

func TestAddressAndSourceCountersAreSeparate(t *testing.T) {
	f := newFixture(t)
	for range 3 {
		_, _ = f.allow(t, ratelimit.PasswordReset, "acme", ratelimit.Subjects{Address: " Ada@Acme.com "})
	}
	limited := func(address string, ip netip.Addr) bool {
		_, l := f.allow(t, ratelimit.PasswordReset, "acme", ratelimit.Subjects{Address: address, Source: ip})
		return l != nil
	}
	if !limited("ada@acme.com", none) {
		t.Error("another spelling of the address is not limited")
	}
	if limited("grace@acme.com", none) {
		t.Error("another address is limited")
	}
	if limited("", none) {
		t.Error("a request without an address or source is limited")
	}
	ip := netip.MustParseAddr("203.0.113.7")
	for i := range 10 {
		if limited("user"+string(rune('a'+i))+"@acme.com", ip) {
			t.Fatalf("request %d from one source was refused", i+1)
		}
	}
	if !limited("new@acme.com", ip) {
		t.Error("the eleventh request from one source was allowed")
	}
	if limited("new@acme.com", netip.MustParseAddr("203.0.113.8")) {
		t.Error("another source is limited")
	}
}

func TestTenantCounter(t *testing.T) {
	f := newFixture(t)
	small := ratelimit.Purpose{Name: "small", Tenant: ratelimit.Rule{Max: 4, Window: time.Hour, Lockout: 10 * time.Minute}}
	for i := 1; i <= 4; i++ {
		if _, limited := f.allow(t, small, "acme", ratelimit.Subjects{User: "user" + string(rune('a'+i))}); limited != nil {
			t.Fatalf("attempt %d was refused", i)
		}
	}
	_, limited := f.allow(t, small, "acme", ratelimit.Subjects{User: "someone-new"})
	if limited == nil || limited.RetryAfter < 9*time.Minute || limited.RetryAfter > 10*time.Minute {
		t.Fatalf("the fifth attempt in the tenant: %v", limited)
	}
	if _, limited := f.allow(t, small, "globex", ratelimit.Subjects{}); limited != nil {
		t.Error("another tenant is limited")
	}
	if _, limited := f.allow(t, ratelimit.SignIn, "acme", ratelimit.Subjects{User: "ada"}); limited != nil {
		t.Error("another purpose in the tenant is limited")
	}
}

func TestSuccessOfAPurposeWithAddressAndTenant(t *testing.T) {
	f := newFixture(t)
	p := ratelimit.Purpose{
		Name:    "code",
		Address: ratelimit.Rule{Max: 2, Window: time.Hour, Lockout: time.Hour},
		Tenant:  ratelimit.Rule{Max: 3, Window: time.Hour, Lockout: time.Hour},
	}
	subjects := ratelimit.Subjects{Address: "ada@acme.com"}
	for i := range 20 {
		attempt, limited := f.allow(t, p, "acme", subjects)
		if limited != nil {
			t.Fatalf("attempt %d after successes was refused", i+1)
		}
		if err := attempt.Succeeded(ctx); err != nil {
			t.Fatal(err)
		}
	}
}

func TestLimitedErrorSeconds(t *testing.T) {
	for in, want := range map[time.Duration]int{0: 1, time.Millisecond: 1, time.Second: 1, 1001 * time.Millisecond: 2, 15 * time.Minute: 900} {
		if got := (&ratelimit.LimitedError{RetryAfter: in}).Seconds(); got != want {
			t.Errorf("%v: %d, want %d", in, got, want)
		}
	}
}

func TestInvalidRulesAreRefused(t *testing.T) {
	f := newFixture(t)
	for name, rule := range map[string]ratelimit.Rule{
		"no window":   {Max: 1, Lockout: time.Minute},
		"no lockout":  {Max: 1, Window: time.Minute},
		"long window": {Max: 1, Window: 25 * time.Hour, Lockout: time.Minute},
	} {
		_, err := f.limiter.Allow(ctx, ratelimit.Purpose{Name: "bad", Tenant: rule}, "acme", ratelimit.Subjects{})
		var limited *ratelimit.LimitedError
		if err == nil || errors.As(err, &limited) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if _, err := f.limiter.Allow(ctx, ratelimit.Purpose{Name: "none"}, "acme", ratelimit.Subjects{}); err != nil {
		t.Errorf("a purpose without rules: %v", err)
	}
}

func TestPurgeUsesTheWindowOfTheCounter(t *testing.T) {
	f := newFixture(t)
	_, _ = f.allow(t, ratelimit.PasswordReset, "acme", ratelimit.Subjects{Address: "a@acme.com"}) // one hour
	f.try(t, "acme", "ada", none)                                                                 // 15 minutes
	f.exec(t, "UPDATE rate_limits SET window_start = now() - interval '20 minutes'")
	if err := ratelimit.Purge(ctx, f.pool); err != nil {
		t.Fatal(err)
	}
	var windows []int
	rows, err := f.pool.Query(ctx, "SELECT window_seconds FROM rate_limits")
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	for rows.Next() {
		var w int
		if err := rows.Scan(&w); err != nil {
			t.Fatal(err)
		}
		windows = append(windows, w)
	}
	// The counters of the address and of the tenant, both of an hour.
	if len(windows) != 2 || windows[0] != 3600 || windows[1] != 3600 {
		t.Errorf("windows left: %v, want only those of an hour", windows)
	}
}

func TestRowOfThePreviousReleaseCounts(t *testing.T) {
	f := newFixture(t)
	// The previous release does not write window_seconds, so the default applies.
	f.exec(t, "INSERT INTO rate_limits (tenant_id, key, attempts, window_start) VALUES ('acme', '\\x00', 1, now() - interval '16 minutes')")
	var seconds int
	if err := f.pool.QueryRow(ctx, "SELECT window_seconds FROM rate_limits").Scan(&seconds); err != nil || seconds != 900 {
		t.Fatalf("window_seconds = %d, %v", seconds, err)
	}
	if err := ratelimit.Purge(ctx, f.pool); err != nil {
		t.Fatal(err)
	}
	var n int
	if err := f.pool.QueryRow(ctx, "SELECT count(*) FROM rate_limits").Scan(&n); err != nil || n != 0 {
		t.Errorf("%d rows, %v", n, err)
	}
}

// A request that a limit refuses counts against its source and that limit, not
// against the other counters.
func TestARefusedRequestDoesNotFillOtherCounters(t *testing.T) {
	ip := netip.MustParseAddr("203.0.113.7")
	other := netip.MustParseAddr("203.0.113.8")
	t.Run("the source is over its limit", func(t *testing.T) {
		f := newFixture(t)
		for i := range 400 {
			_, _ = f.allow(t, ratelimit.PasswordReset, "acme", ratelimit.Subjects{Address: fmt.Sprintf("u%d@acme.com", i), Source: ip})
		}
		if _, limited := f.allow(t, ratelimit.PasswordReset, "acme", ratelimit.Subjects{Address: "u399@acme.com", Source: other}); limited != nil {
			t.Error("one source used up the tenant")
		}
		for range 10 {
			f.try(t, "acme", "ada", ip)
		}
		for range 20 {
			f.try(t, "acme", "x", ip)
		}
		for range 10 {
			f.try(t, "acme", "grace", ip)
		}
		if _, ok := f.try(t, "acme", "grace", other); !ok {
			t.Error("a refused source locked an account")
		}
	})
	t.Run("the address is over its limit", func(t *testing.T) {
		f := newFixture(t)
		purpose := ratelimit.Purpose{
			Name:    "test",
			Address: ratelimit.Rule{Max: 1, Window: time.Hour, Lockout: time.Hour},
			Tenant:  ratelimit.Rule{Max: 3, Window: time.Hour, Lockout: time.Hour},
		}
		for range 10 {
			_, _ = f.allow(t, purpose, "acme", ratelimit.Subjects{Address: "ada@acme.com"})
		}
		if _, limited := f.allow(t, purpose, "acme", ratelimit.Subjects{Address: "grace@acme.com"}); limited != nil {
			t.Error("one address used up the tenant")
		}
	})
	t.Run("the tenant is over its limit", func(t *testing.T) {
		f := newFixture(t)
		purpose := ratelimit.Purpose{
			Name:    "test",
			Address: ratelimit.Rule{Max: 1, Window: time.Hour, Lockout: time.Hour},
			Tenant:  ratelimit.Rule{Max: 1, Window: time.Minute, Lockout: time.Minute},
		}
		_, _ = f.allow(t, purpose, "acme", ratelimit.Subjects{Address: "first@acme.com"})
		for range 3 {
			_, _ = f.allow(t, purpose, "acme", ratelimit.Subjects{Address: "ada@acme.com"})
		}
		f.exec(t, "UPDATE rate_limits SET locked_until = NULL, window_start = now() - interval '2 minutes' WHERE window_seconds = 60")
		if _, limited := f.allow(t, purpose, "acme", ratelimit.Subjects{Address: "ada@acme.com"}); limited != nil {
			t.Error("the tenant limit filled the counter of an address")
		}
	})
}

func TestOnlyTheAttemptThatStartsALockIsMarked(t *testing.T) {
	f := newFixture(t)
	small := ratelimit.Purpose{Name: "small", Source: ratelimit.Rule{Max: 2, Window: time.Hour, Lockout: 10 * time.Minute}}
	ip := netip.MustParseAddr("192.0.2.1")
	for i := 1; i <= 2; i++ {
		if _, limited := f.allow(t, small, "acme", ratelimit.Subjects{Source: ip}); limited != nil {
			t.Fatalf("attempt %d was refused", i)
		}
	}
	_, first := f.allow(t, small, "acme", ratelimit.Subjects{Source: ip})
	if first == nil || !first.Started {
		t.Fatalf("the attempt that went over the limit: %+v", first)
	}
	for i := 0; i < 3; i++ {
		if _, again := f.allow(t, small, "acme", ratelimit.Subjects{Source: ip}); again == nil || again.Started {
			t.Fatalf("a refusal inside the lockout is marked as the start: %+v", again)
		}
	}
	// A lock that has ended and starts again is marked again.
	f.exec(t, "UPDATE rate_limits SET locked_until = now() - interval '1 second'")
	for i := 1; i <= 2; i++ {
		_, _ = f.allow(t, small, "acme", ratelimit.Subjects{Source: ip})
	}
	if _, second := f.allow(t, small, "acme", ratelimit.Subjects{Source: ip}); second == nil || !second.Started {
		t.Fatalf("the second lockout: %+v", second)
	}
}

func TestIPv6PrefixesOfOneSiteShareALargerLimit(t *testing.T) {
	f := newFixture(t)
	small := ratelimit.Purpose{Name: "small", Source: ratelimit.Rule{Max: 2, Window: time.Hour, Lockout: 10 * time.Minute}}
	// Each /64 of one /48 has its own limit of 2, and the /48 allows 20 in all.
	allowed := 0
	for i := 0; i < 40; i++ {
		ip := netip.MustParseAddr(fmt.Sprintf("2001:db8:1:%x::1", i+1))
		if _, limited := f.allow(t, small, "acme", ratelimit.Subjects{Source: ip}); limited == nil {
			allowed++
		}
	}
	if want := 2 * ratelimit.AggregateFactor; allowed != want {
		t.Fatalf("%d attempts allowed from one /48, want %d", allowed, want)
	}
	_, limited := f.allow(t, small, "acme", ratelimit.Subjects{Source: netip.MustParseAddr("2001:db8:1:ffff::9")})
	if limited == nil || limited.Counter != "ip48" {
		t.Errorf("the refusal: %+v", limited)
	}
	// Another /48 and IPv4 are not affected.
	for _, other := range []string{"2001:db8:2::1", "192.0.2.77"} {
		if _, limited := f.allow(t, small, "acme", ratelimit.Subjects{Source: netip.MustParseAddr(other)}); limited != nil {
			t.Errorf("%s is limited: %+v", other, limited)
		}
	}
	// A /64 alone is still limited as before.
	one := netip.MustParseAddr("2001:db8:3::1")
	_, _ = f.allow(t, small, "acme", ratelimit.Subjects{Source: one})
	_, _ = f.allow(t, small, "acme", ratelimit.Subjects{Source: one})
	if _, limited := f.allow(t, small, "acme", ratelimit.Subjects{Source: one}); limited == nil || limited.Counter != "ip" {
		t.Errorf("a single /64: %+v", limited)
	}
}

func TestCancelGivesEveryAttemptBack(t *testing.T) {
	f := newFixture(t)
	ip := netip.MustParseAddr("192.0.2.5")
	for range 4 {
		attempt, ok := f.try(t, "acme", "ada@acme.com", ip)
		if !ok {
			t.Fatal("refused")
		}
		if err := attempt.Cancel(ctx); err != nil {
			t.Fatal(err)
		}
	}
	// Four cancelled attempts used nothing: the account still has all 5.
	for i := 1; i <= 5; i++ {
		if _, ok := f.try(t, "acme", "ada@acme.com", ip); !ok {
			t.Fatalf("attempt %d was refused after cancelled ones", i)
		}
	}
	if _, ok := f.try(t, "acme", "ada@acme.com", ip); ok {
		t.Error("the sixth attempt was allowed")
	}
}

func (f fixture) expire(t *testing.T, seconds int) {
	t.Helper()
	if _, err := f.pool.Exec(ctx, `UPDATE rate_limits SET window_start = window_start - make_interval(secs => $1::int), locked_until = locked_until - make_interval(secs => $1::int)`, seconds); err != nil {
		t.Fatal(err)
	}
}

// Guesses from one source lock that source as early as before, and guesses from
// many sources lock the account only at ten times as many.
func TestAccountLockoutNeedsGuessesFromManySources(t *testing.T) {
	f := newFixture(t)
	user := func(i int) ratelimit.Subjects {
		return ratelimit.Subjects{User: "ada@acme.com", Source: netip.MustParseAddr(fmt.Sprintf("198.51.100.%d", i))}
	}
	// One source: refused at the sixth attempt, as before.
	for range ratelimit.SignIn.User.Max {
		if _, limited := f.allow(t, ratelimit.SignIn, "acme", user(1)); limited != nil {
			t.Fatalf("refused too early: %v", limited)
		}
	}
	if _, limited := f.allow(t, ratelimit.SignIn, "acme", user(1)); limited == nil || limited.Counter != "pair" {
		t.Fatalf("the source is not locked: %v", limited)
	}
	// The same account from another source is not locked by that.
	if _, limited := f.allow(t, ratelimit.SignIn, "acme", user(2)); limited != nil {
		t.Fatalf("another source refused: %v", limited)
	}
	// Many sources, a few guesses each: the account is locked at ten times the
	// limit of one source.
	used := 1 + ratelimit.SignIn.User.Max // sources 1 and 2 are counted above, for the account
	var last *ratelimit.LimitedError
	for i := 3; i < 100 && last == nil; i++ {
		if _, last = f.allow(t, ratelimit.SignIn, "acme", user(i)); last == nil {
			used++
		}
	}
	if last == nil || last.Counter != "account" || used != ratelimit.AccountFactor*ratelimit.SignIn.User.Max {
		t.Fatalf("account not locked as expected after %d attempts: %v", used, last)
	}
}

// A source that signed in to the account before may still sign in while guesses
// from everywhere have locked the account, and has its own limit as always.
func TestKnownSourceIsNotLockedOutByOthers(t *testing.T) {
	f := newFixture(t)
	home := netip.MustParseAddr("203.0.113.9")
	subj := ratelimit.Subjects{User: "ada@acme.com", Source: home}
	if err := f.limiter.MarkKnown(ctx, ratelimit.SignIn, "acme", home, "ada@acme.com"); err != nil {
		t.Fatal(err)
	}
	for i := range 200 {
		_, _ = f.allow(t, ratelimit.SignIn, "acme", ratelimit.Subjects{User: "ada@acme.com", Source: netip.MustParseAddr(fmt.Sprintf("198.51.%d.%d", i/200, i%200+1))})
	}
	if _, limited := f.allow(t, ratelimit.SignIn, "acme", ratelimit.Subjects{User: "ada@acme.com", Source: netip.MustParseAddr("192.0.2.200")}); limited == nil || limited.Counter != "account" {
		t.Fatalf("a stranger is not refused: %v", limited)
	}
	for range ratelimit.SignIn.User.Max {
		if _, limited := f.allow(t, ratelimit.SignIn, "acme", subj); limited != nil {
			t.Fatalf("the known source is refused: %v", limited)
		}
	}
	if _, limited := f.allow(t, ratelimit.SignIn, "acme", subj); limited == nil || limited.Counter != "pair" {
		t.Fatalf("the known source can guess without end: %v", limited)
	}
	// The marker is for the source and the account, and runs out.
	f.expire(t, 31*24*3600)
	if _, limited := f.allow(t, ratelimit.SignIn, "acme", subj); limited != nil {
		t.Fatalf("after the windows: %v", limited)
	}
}

// A reset starts the account over at the address it comes from too.
func TestClearUserForgetsTheAccountAtTheSource(t *testing.T) {
	f := newFixture(t)
	home := netip.MustParseAddr("203.0.113.9")
	subj := ratelimit.Subjects{User: "ada@acme.com", ID: "u1", Source: home}
	for range ratelimit.SignIn.User.Max + 1 {
		_, _ = f.allow(t, ratelimit.SignIn, "acme", subj)
	}
	if _, limited := f.allow(t, ratelimit.SignIn, "acme", subj); limited == nil {
		t.Fatal("not locked")
	}
	if err := f.limiter.ClearUser(ratelimit.WithSource(ctx, home), ratelimit.SignIn, "acme", "u1", "ada@acme.com"); err != nil {
		t.Fatal(err)
	}
	if _, limited := f.allow(t, ratelimit.SignIn, "acme", subj); limited != nil {
		t.Errorf("account still locked at the source: %v", limited)
	}
}

// The steps of a sign-in with Google or Apple let in as many requests per
// address as the sign-in request of the password page does: people behind one
// address (an office, a mobile network) sign in the same way.
func TestSocialLimitsAreNotLowerThanTheLoginLimit(t *testing.T) {
	login := ratelimit.LoginRequest.Source
	for _, p := range []ratelimit.Purpose{ratelimit.SocialStart, ratelimit.SocialCallback, ratelimit.SocialContinue} {
		if p.Source.Max < login.Max || p.Source.Window != login.Window {
			t.Errorf("%s: %d in %s, the login request has %d in %s", p.Name, p.Source.Max, p.Source.Window, login.Max, login.Window)
		}
	}
}
