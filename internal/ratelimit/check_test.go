package ratelimit_test

import (
	"context"
	"errors"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/tugrahq/tugra/internal/ratelimit"
)

var caller = ratelimit.Subjects{User: "backend", Source: netip.MustParseAddr("192.0.2.7")}

// tally says what became of checks: how many were let in to check their
// credential, answered or refused, and the most that ran at once.
type tally struct{ checked, answered, refused, most int }

// atOnce runs n checks of the client limit at the same moment, over the given
// limiters. finish ends a check that was let in.
func (f fixture) atOnce(t *testing.T, n int, limiters []*ratelimit.Limiter, finish func(*ratelimit.Check) error) tally {
	t.Helper()
	var let, ok, no, running, peak atomic.Int32
	var wg sync.WaitGroup
	for i := range n {
		wg.Go(func() {
			check, err := limiters[i%len(limiters)].Check(ctx, ratelimit.TokenClient, "acme", caller)
			var limited *ratelimit.LimitedError
			if errors.As(err, &limited) {
				no.Add(1)
				return
			}
			if err != nil {
				t.Error(err)
				return
			}
			defer check.Done()
			let.Add(1)
			for now := running.Add(1); ; {
				old := peak.Load()
				if now <= old || peak.CompareAndSwap(old, now) {
					break
				}
			}
			// The time that the credential takes to check: the others arrive.
			time.Sleep(20 * time.Millisecond)
			running.Add(-1)
			switch err := finish(check); {
			case errors.As(err, &limited):
				no.Add(1)
			case err != nil:
				t.Error(err)
			default:
				ok.Add(1)
			}
		})
	}
	wg.Wait()
	return tally{checked: int(let.Load()), answered: int(ok.Load()), refused: int(no.Load()), most: int(peak.Load())}
}

func failed(c *ratelimit.Check) error    { return c.Failed(ctx) }
func succeeded(c *ratelimit.Check) error { return c.Succeeded(ctx) }

func (f fixture) rows(t *testing.T) (n int) {
	t.Helper()
	if err := f.pool.QueryRow(ctx, "SELECT count(*) FROM rate_limits").Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

func TestRightChecksRunningAtOnceAreAllLetThrough(t *testing.T) {
	f := newFixture(t)
	limit := ratelimit.TokenClient.Source.Max
	got := f.atOnce(t, 4*limit, []*ratelimit.Limiter{f.limiter}, succeeded)
	if got.answered != 4*limit || got.refused != 0 {
		t.Fatalf("%+v", got)
	}
	if got.most > limit {
		t.Errorf("%d ran at once, the limit is %d", got.most, limit)
	}
	if n := f.rows(t); n != 0 {
		t.Errorf("right checks wrote %d counters", n)
	}
}

func TestWrongChecksRunningAtOnceStopAtTheLimit(t *testing.T) {
	f := newFixture(t)
	limit := ratelimit.TokenClient.Source.Max
	got := f.atOnce(t, 4*limit, []*ratelimit.Limiter{f.limiter}, failed)
	if got.checked != limit || got.answered != limit || got.refused != 3*limit {
		t.Fatalf("%+v, the limit is %d", got, limit)
	}
	if _, err := f.limiter.Check(ctx, ratelimit.TokenClient, "acme", caller); err == nil {
		t.Error("the address is not locked")
	}
	// Failures of one tenant say nothing about another.
	check, err := f.limiter.Check(ctx, ratelimit.TokenClient, "globex", caller)
	if err != nil {
		t.Fatal(err)
	}
	check.Done()
}

// Each process holds back its own checks, so two of them let at most twice the
// limit be checked.
func TestWrongChecksOfTwoProcessesAreBounded(t *testing.T) {
	f := newFixture(t)
	limit := ratelimit.TokenClient.Source.Max
	got := f.atOnce(t, 8*limit, []*ratelimit.Limiter{f.limiter, ratelimit.New(f.pool, secret)}, failed)
	// A failure over the limit finds the lock when it is counted, so it is
	// refused and not answered.
	if got.checked > 2*limit || got.answered != limit || got.answered+got.refused != 8*limit {
		t.Fatalf("%+v, the limit is %d", got, limit)
	}
}

func TestSuccessStartsTheClientOverButNotTheAddress(t *testing.T) {
	f := newFixture(t)
	fail := func(n int) {
		t.Helper()
		for range n {
			check, err := f.limiter.Check(ctx, ratelimit.TokenClient, "acme", caller)
			if err != nil {
				t.Fatal(err)
			}
			if err := check.Failed(ctx); err != nil {
				t.Fatal(err)
			}
		}
	}
	fail(29)
	check, err := f.limiter.Check(ctx, ratelimit.TokenClient, "acme", caller)
	if err != nil {
		t.Fatal(err)
	}
	if err := check.Succeeded(ctx); err != nil {
		t.Fatal(err)
	}
	// Only the address is left, one failure from its lock.
	if n := f.rows(t); n != 1 {
		t.Errorf("%d counters, want the address only", n)
	}
	fail(1)
	var limited *ratelimit.LimitedError
	_, err = f.limiter.Check(ctx, ratelimit.TokenClient, "acme", caller)
	if !errors.As(err, &limited) || limited.Counter != "ip" || limited.RetryAfter < 4*time.Minute {
		t.Fatalf("err = %v", err)
	}
}

// A success that runs while a lock starts does not lift it.
func TestSuccessDoesNotLiftALock(t *testing.T) {
	f := newFixture(t)
	p := ratelimit.Purpose{Name: "p", User: ratelimit.Rule{Max: 3, Window: time.Hour, Lockout: time.Hour}}
	subjects := ratelimit.Subjects{User: "backend"}
	check := func() *ratelimit.Check {
		t.Helper()
		c, err := f.limiter.Check(ctx, p, "acme", subjects)
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	if err := check().Failed(ctx); err != nil {
		t.Fatal(err)
	}
	right := check()
	// Another process locks the counter while the right check runs.
	f.exec(t, "UPDATE rate_limits SET locked_until = now() + interval '1 hour'")
	if err := right.Succeeded(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := f.limiter.Check(ctx, p, "acme", subjects); err == nil {
		t.Error("the lock was lifted")
	}
}

func TestWaitingCheckEndsWithItsContext(t *testing.T) {
	f := newFixture(t)
	p := ratelimit.Purpose{Name: "p", User: ratelimit.Rule{Max: 1, Window: time.Hour, Lockout: time.Hour}}
	subjects := ratelimit.Subjects{User: "backend"}
	first, err := f.limiter.Check(ctx, p, "acme", subjects)
	if err != nil {
		t.Fatal(err)
	}
	short, cancel := context.WithTimeout(ctx, 200*time.Millisecond)
	defer cancel()
	if _, err := f.limiter.Check(short, p, "acme", subjects); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("err = %v", err)
	}
	first.Done()
	second, err := f.limiter.Check(ctx, p, "acme", subjects)
	if err != nil {
		t.Fatal(err)
	}
	second.Done()
}

func TestCheckRefusesOtherPurposes(t *testing.T) {
	f := newFixture(t)
	for _, p := range []ratelimit.Purpose{ratelimit.SignIn, ratelimit.PasswordReset} {
		if _, err := f.limiter.Check(ctx, p, "acme", caller); err == nil {
			t.Errorf("%s was accepted", p.Name)
		}
	}
}
