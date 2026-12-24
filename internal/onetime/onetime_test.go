package onetime_test

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/tugrahq/tugra/internal/db"
	"github.com/tugrahq/tugra/internal/dbtest"
	"github.com/tugrahq/tugra/internal/directory"
	"github.com/tugrahq/tugra/internal/onetime"
)

var ctx = context.Background()

type fixture struct {
	pool  *pgxpool.Pool
	store *onetime.Store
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
	return fixture{pool, onetime.New(pool)}
}

func (f fixture) issue(t *testing.T, tenant, purpose, subject string) string {
	t.Helper()
	token, err := f.store.Issue(ctx, onetime.Params{Tenant: tenant, Purpose: purpose, Subject: subject, TTL: time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	return token
}

func (f fixture) exec(t *testing.T, query string) {
	t.Helper()
	if _, err := f.pool.Exec(ctx, query); err != nil {
		t.Fatal(err)
	}
}

func (f fixture) count(t *testing.T) int {
	t.Helper()
	var n int
	if err := f.pool.QueryRow(ctx, "SELECT count(*) FROM one_time_tokens").Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

func TestTokenWorksOnce(t *testing.T) {
	f := newFixture(t)
	token, err := f.store.Issue(ctx, onetime.Params{Tenant: "acme", Purpose: "password_reset", Subject: "u1", TTL: time.Hour, Data: []byte("bound")})
	if err != nil {
		t.Fatal(err)
	}
	if len(token) < 43 {
		t.Errorf("token has %d characters, want at least 128 bits", len(token))
	}
	got, err := f.store.Consume(ctx, "acme", "password_reset", token)
	if err != nil || got.Subject != "u1" || string(got.Data) != "bound" {
		t.Fatalf("got %+v, %v", got, err)
	}
	if _, err := f.store.Consume(ctx, "acme", "password_reset", token); !errors.Is(err, onetime.ErrInvalid) {
		t.Errorf("second use: %v", err)
	}
}

func TestConcurrentConsumeWorksOnce(t *testing.T) {
	f := newFixture(t)
	token := f.issue(t, "acme", "password_reset", "u1")
	var ok atomic.Int32
	var wg sync.WaitGroup
	for range 40 {
		wg.Go(func() {
			if _, err := f.store.Consume(ctx, "acme", "password_reset", token); err == nil {
				ok.Add(1)
			} else if !errors.Is(err, onetime.ErrInvalid) {
				t.Error(err)
			}
		})
	}
	wg.Wait()
	if ok.Load() != 1 {
		t.Fatalf("%d concurrent calls consumed the token, want 1", ok.Load())
	}
}

func TestExpiredTokenIsInvalid(t *testing.T) {
	f := newFixture(t)
	token := f.issue(t, "acme", "password_reset", "u1")
	f.exec(t, "UPDATE one_time_tokens SET expires_at = now() - interval '1 second'")
	if _, err := f.store.Consume(ctx, "acme", "password_reset", token); !errors.Is(err, onetime.ErrInvalid) {
		t.Errorf("expired token: %v", err)
	}
}

func TestPurposesAndTenantsDoNotCross(t *testing.T) {
	f := newFixture(t)
	token := f.issue(t, "acme", "password_reset", "u1")
	if _, err := f.store.Consume(ctx, "acme", "email_verify", token); !errors.Is(err, onetime.ErrInvalid) {
		t.Errorf("another purpose: %v", err)
	}
	if _, err := f.store.Consume(ctx, "globex", "password_reset", token); !errors.Is(err, onetime.ErrInvalid) {
		t.Errorf("another tenant: %v", err)
	}
	// The wrong tries did not use the token up.
	if _, err := f.store.Consume(ctx, "acme", "password_reset", token); err != nil {
		t.Errorf("the right purpose and tenant: %v", err)
	}
}

func TestBadTokensAreInvalid(t *testing.T) {
	f := newFixture(t)
	token := f.issue(t, "acme", "password_reset", "u1")
	for _, bad := range []string{"", "x", token[:len(token)-1], token + "A", strings.ToUpper(token), strings.Repeat("A", len(token)), token + "\x00"} {
		if bad == token {
			continue
		}
		if _, err := f.store.Consume(ctx, "acme", "password_reset", bad); !errors.Is(err, onetime.ErrInvalid) {
			t.Errorf("%q: %v", bad, err)
		}
	}
}

func TestOnlyTheHashIsStored(t *testing.T) {
	f := newFixture(t)
	token := f.issue(t, "acme", "password_reset", "u1")
	var hash []byte
	if err := f.pool.QueryRow(ctx, "SELECT hash FROM one_time_tokens").Scan(&hash); err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(hash, []byte(token)) || len(hash) != 32 {
		t.Errorf("stored hash %x", hash)
	}
	if token2 := f.issue(t, "acme", "password_reset", "u1"); token2 == token {
		t.Error("two tokens are equal")
	}
}

func TestIssueReplacesOlderTokens(t *testing.T) {
	f := newFixture(t)
	params := onetime.Params{Tenant: "acme", Purpose: "password_reset", Subject: "u1", TTL: time.Hour, Replace: true}
	first, err := f.store.Issue(ctx, params)
	if err != nil {
		t.Fatal(err)
	}
	other := f.issue(t, "acme", "email_verify", "u1")
	another := f.issue(t, "acme", "password_reset", "u2")
	second, err := f.store.Issue(ctx, params)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.store.Consume(ctx, "acme", "password_reset", first); !errors.Is(err, onetime.ErrInvalid) {
		t.Errorf("the older token still works: %v", err)
	}
	for _, c := range []struct{ purpose, token string }{{"password_reset", second}, {"email_verify", other}, {"password_reset", another}} {
		if _, err := f.store.Consume(ctx, "acme", c.purpose, c.token); err != nil {
			t.Errorf("%s: %v", c.purpose, err)
		}
	}
}

func TestIssueWithoutReplaceKeepsOlderTokens(t *testing.T) {
	f := newFixture(t)
	first := f.issue(t, "acme", "invitation", "u1")
	f.issue(t, "acme", "invitation", "u1")
	if _, err := f.store.Consume(ctx, "acme", "invitation", first); err != nil {
		t.Error(err)
	}
}

func TestConcurrentReplacingIssueLeavesOneToken(t *testing.T) {
	f := newFixture(t)
	var wg sync.WaitGroup
	for range 20 {
		wg.Go(func() {
			if _, err := f.store.Issue(ctx, onetime.Params{Tenant: "acme", Purpose: "password_reset", Subject: "u1", TTL: time.Hour, Replace: true}); err != nil {
				t.Error(err)
			}
		})
	}
	wg.Wait()
	if n := f.count(t); n != 1 {
		t.Fatalf("%d tokens left, want 1", n)
	}
}

func TestInvalidate(t *testing.T) {
	f := newFixture(t)
	reset := f.issue(t, "acme", "password_reset", "u1")
	verify := f.issue(t, "acme", "email_verify", "u1")
	otherUser := f.issue(t, "acme", "password_reset", "u2")
	otherTenant := f.issue(t, "globex", "password_reset", "u1")

	if err := f.store.Invalidate(ctx, "acme", "u1", "email_verify"); err != nil {
		t.Fatal(err)
	}
	if _, err := f.store.Consume(ctx, "acme", "email_verify", verify); !errors.Is(err, onetime.ErrInvalid) {
		t.Errorf("invalidated purpose: %v", err)
	}
	if err := f.store.Invalidate(ctx, "acme", "u1"); err != nil {
		t.Fatal(err)
	}
	if _, err := f.store.Consume(ctx, "acme", "password_reset", reset); !errors.Is(err, onetime.ErrInvalid) {
		t.Errorf("invalidated subject: %v", err)
	}
	if _, err := f.store.Consume(ctx, "acme", "password_reset", otherUser); err != nil {
		t.Errorf("another subject: %v", err)
	}
	if _, err := f.store.Consume(ctx, "globex", "password_reset", otherTenant); err != nil {
		t.Errorf("another tenant: %v", err)
	}
}

func TestPurge(t *testing.T) {
	f := newFixture(t)
	f.issue(t, "acme", "p", "expired")
	f.exec(t, "UPDATE one_time_tokens SET expires_at = now() - interval '1 second'")
	used := f.issue(t, "acme", "p", "used")
	if _, err := f.store.Consume(ctx, "acme", "p", used); err != nil {
		t.Fatal(err)
	}
	live := f.issue(t, "acme", "p", "live")
	if err := onetime.Purge(ctx, f.pool); err != nil || f.count(t) != 1 {
		t.Fatalf("%d tokens after the purge, want the live one: %v", f.count(t), err)
	}
	if _, err := f.store.Consume(ctx, "acme", "p", live); err != nil {
		t.Error(err)
	}
}

func TestIssueRefusesBadParams(t *testing.T) {
	f := newFixture(t)
	good := onetime.Params{Tenant: "acme", Purpose: "p", Subject: "s", TTL: time.Minute}
	for name, mutate := range map[string]func(*onetime.Params){
		"tenant":         func(p *onetime.Params) { p.Tenant = "" },
		"purpose":        func(p *onetime.Params) { p.Purpose = "" },
		"subject":        func(p *onetime.Params) { p.Subject = "" },
		"ttl":            func(p *onetime.Params) { p.TTL = 0 },
		"unknown tenant": func(p *onetime.Params) { p.Tenant = "nobody" },
	} {
		p := good
		mutate(&p)
		if _, err := f.store.Issue(ctx, p); err == nil {
			t.Errorf("%s: no error", name)
		}
	}
}

func TestDatabaseErrors(t *testing.T) {
	f := newFixture(t)
	token := f.issue(t, "acme", "p", "s")
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := f.store.Consume(cancelled, "acme", "p", token); err == nil || errors.Is(err, onetime.ErrInvalid) {
		t.Errorf("consume: %v", err)
	}
	if err := f.store.Invalidate(cancelled, "acme", "s"); err == nil {
		t.Error("invalidate: no error")
	}
	if err := onetime.Purge(cancelled, f.pool); err == nil {
		t.Error("purge: no error")
	}
	if _, err := f.store.Issue(cancelled, onetime.Params{Tenant: "acme", Purpose: "p", Subject: "s", TTL: time.Minute}); err == nil {
		t.Error("issue: no error")
	}
}

func TestSeenIsTrueOnce(t *testing.T) {
	f := newFixture(t)
	pool, s := f.pool, f.store
	if first, err := s.Seen(ctx, "acme", "native_token", "a-value", time.Minute); err != nil || !first {
		t.Fatalf("first = %v, %v", first, err)
	}
	if first, err := s.Seen(ctx, "acme", "native_token", "a-value", time.Minute); err != nil || first {
		t.Fatalf("second = %v, %v", first, err)
	}
	// Another value, another purpose and another tenant are other things.
	for _, c := range [][3]string{{"acme", "native_token", "b-value"}, {"acme", "other", "a-value"}, {"globex", "native_token", "a-value"}} {
		if first, err := s.Seen(ctx, c[0], c[1], c[2], time.Minute); err != nil || !first {
			t.Errorf("%v = %v, %v", c, first, err)
		}
	}
	for _, bad := range [][3]string{{"", "p", "v"}, {"acme", "", "v"}, {"acme", "p", ""}} {
		if _, err := s.Seen(ctx, bad[0], bad[1], bad[2], time.Minute); err == nil {
			t.Errorf("%v accepted", bad)
		}
	}
	if _, err := s.Seen(ctx, "acme", "p", "v", 0); err == nil {
		t.Error("a zero ttl was accepted")
	}
	// Only a hash is stored, and the row ends with the ttl like any token.
	var n int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM one_time_tokens WHERE encode(hash, 'escape') LIKE '%a-value%'`).Scan(&n); err != nil || n != 0 {
		t.Errorf("the value is stored: %d, %v", n, err)
	}
	if _, err := pool.Exec(ctx, `UPDATE one_time_tokens SET expires_at = now() - interval '1 second'`); err != nil {
		t.Fatal(err)
	}
	if err := onetime.Purge(ctx, pool); err != nil {
		t.Fatal(err)
	}
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM one_time_tokens`).Scan(&n); err != nil || n != 0 {
		t.Errorf("rows after the purge: %d, %v", n, err)
	}
}

func TestForgetMakesAValueNewAgain(t *testing.T) {
	f := newFixture(t)
	s := f.store
	if first, err := s.Seen(ctx, "acme", "event", "e-1", time.Minute); err != nil || !first {
		t.Fatalf("first = %v, %v", first, err)
	}
	// Another purpose and another tenant do not take it back.
	for _, c := range [][2]string{{"acme", "other"}, {"globex", "event"}} {
		if gone, err := s.Forget(ctx, c[0], c[1], "e-1"); err != nil || gone {
			t.Errorf("%v: %v, %v", c, gone, err)
		}
	}
	if first, _ := s.Seen(ctx, "acme", "event", "e-1", time.Minute); first {
		t.Fatal("a value of another purpose or tenant was forgotten")
	}
	if gone, err := s.Forget(ctx, "acme", "event", "e-1"); err != nil || !gone {
		t.Fatalf("forget = %v, %v", gone, err)
	}
	if first, err := s.Seen(ctx, "acme", "event", "e-1", time.Minute); err != nil || !first {
		t.Errorf("after forget = %v, %v", first, err)
	}
	if gone, err := s.Forget(ctx, "acme", "event", "never"); err != nil || gone {
		t.Errorf("a value that was never seen: %v, %v", gone, err)
	}
}
