package ratelimit

// Check is for credentials that are long and random (client secrets and
// authorization codes), where Allow would be wrong: it counts before the check,
// so requests that are still running use up the limit, and every right request
// writes its counters twice. Check counts failures only. A right request reads
// its counters and writes nothing.
//
// Failures must not slip past the limit when many requests run at once, so a
// process runs at most as many checks of a counter as it has failures left.
// The others wait, and none is refused for running at the same time. The limit
// is therefore exact in one process, and at most the number of processes times
// the limit for several.

import (
	"bytes"
	"context"
	"errors"
	"slices"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/tugrahq/tugra/internal/db/dbgen"
)

// gate counts the checks of one counter that run in this process.
type gate struct {
	// refs are the callers that hold the gate, inflight those of them that
	// were let in.
	refs, inflight int
	// version changes when the counter in the database did, so that a caller
	// that waits reads it again.
	version uint64
	// released is closed, and replaced, when a check ends.
	released chan struct{}
}

// Check is one check that was let in. End it with Failed, Succeeded or Done.
type Check struct {
	limiter  *Limiter
	tenant   string
	counters []counter
	gates    []*gate
	// failures tells which counters had failures when the check was let in.
	failures []bool
	done     bool
}

// Check lets one check of purpose in tenant in. It returns a *LimitedError if a
// counter is locked, and waits while so many checks run that their failures
// could pass the limit. The purpose may only count per account and per source.
func (l *Limiter) Check(ctx context.Context, purpose Purpose, tenant string, subjects Subjects) (*Check, error) {
	if purpose.Pair || purpose.Address.Max > 0 || purpose.Tenant.Max > 0 {
		return nil, errors.New("ratelimit: Check counts per account and source only")
	}
	counters, err := l.counters(purpose, subjects, subjects.Source, false, purpose.User, nil)
	if err != nil {
		return nil, err
	}
	c := &Check{limiter: l, tenant: tenant, counters: counters, failures: make([]bool, len(counters))}
	keys := make([][]byte, len(counters))
	for i := range counters {
		keys[i] = counters[i].key
		c.gates = append(c.gates, l.hold(tenant, counters[i].key))
	}
	if err := c.enter(ctx, keys); err != nil {
		c.drop()
		return nil, err
	}
	return c, nil
}

// enter waits until the check may run.
func (c *Check) enter(ctx context.Context, keys [][]byte) error {
	for {
		// The versions first: a change after this is seen, one before it is in
		// what is read.
		versions := c.versions()
		attempts, err := c.read(ctx, keys)
		if err != nil {
			return err
		}
		for {
			admitted, full := c.admit(versions, attempts)
			if admitted {
				return nil
			}
			if full == nil {
				break // A counter changed: read it again.
			}
			select {
			case <-full:
			case <-ctx.Done():
				return ctx.Err()
			}
		}
	}
}

func (c *Check) versions() []uint64 {
	c.limiter.mu.Lock()
	defer c.limiter.mu.Unlock()
	versions := make([]uint64, len(c.gates))
	for i, g := range c.gates {
		versions[i] = g.version
	}
	return versions
}

// read returns the failures of each counter, and a *LimitedError for a locked
// one.
func (c *Check) read(ctx context.Context, keys [][]byte) ([]int, error) {
	rows, err := dbgen.New(c.limiter.pool).ReadCounters(ctx, dbgen.ReadCountersParams{TenantID: c.tenant, Keys: keys})
	if err != nil {
		return nil, err
	}
	attempts := make([]int, len(c.counters))
	for _, row := range rows {
		i := slices.IndexFunc(c.counters, func(counted counter) bool { return bytes.Equal(counted.key, row.Key) })
		if i < 0 {
			continue
		}
		if row.RetrySeconds > 0 {
			return nil, &LimitedError{RetryAfter: time.Duration(row.RetrySeconds) * time.Second, Counter: c.counters[i].kind}
		}
		attempts[i] = int(row.Attempts)
	}
	return attempts, nil
}

// admit lets the check in if every gate has room. Otherwise it returns a channel
// to wait on, or none if a counter changed since versions.
func (c *Check) admit(versions []uint64, attempts []int) (bool, <-chan struct{}) {
	c.limiter.mu.Lock()
	defer c.limiter.mu.Unlock()
	var full <-chan struct{}
	for i, g := range c.gates {
		if g.version != versions[i] {
			return false, nil
		}
		// One check may always run: the counter is not locked.
		if g.inflight > 0 && g.inflight+attempts[i] >= c.counters[i].rule.Max {
			full = g.released
		}
	}
	if full != nil {
		return false, full
	}
	for i, g := range c.gates {
		g.inflight++
		c.failures[i] = attempts[i] > 0
	}
	return true, nil
}

// Failed counts the check as a failure, and locks a counter that reached its
// limit. It returns nil if the caller should answer the failure, and a
// *LimitedError if a counter was locked before, so that the caller refuses.
// It counts even when the caller has gone.
func (c *Check) Failed(ctx context.Context) error {
	defer c.end(true)
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
	defer cancel()
	var limited *LimitedError
	err := pgx.BeginFunc(ctx, c.limiter.pool, func(tx pgx.Tx) error {
		q := dbgen.New(tx)
		for _, counted := range c.counters {
			// The failure that reaches the limit locks, so that no check is let
			// in after the last one that is allowed.
			row, err := q.RegisterAttempt(ctx, dbgen.RegisterAttemptParams{
				TenantID: c.tenant, Key: counted.key, WindowSeconds: counted.rule.Window.Seconds(),
				MaxAttempts: int32(counted.rule.Max - 1), LockoutSeconds: counted.rule.Lockout.Seconds(),
			})
			if err != nil {
				return err
			}
			if row.RetrySeconds > 0 && !row.LockStarted {
				limited = &LimitedError{RetryAfter: time.Duration(row.RetrySeconds) * time.Second, Counter: counted.kind}
				return nil
			}
		}
		return nil
	})
	if err == nil && limited != nil {
		return limited
	}
	return err
}

// Succeeded ends a check that was right. The failures of the account start
// over, as after Attempt.Succeeded, but a lockout stays. The counters of the
// source are not touched, and nothing is written when there were no failures.
func (c *Check) Succeeded(ctx context.Context) error {
	cleared := false
	defer func() { c.end(cleared) }()
	for i, counted := range c.counters {
		if !counted.clear || !c.failures[i] {
			continue
		}
		cleared = true
		if err := dbgen.New(c.limiter.pool).ClearUnlocked(ctx, dbgen.ClearUnlockedParams{TenantID: c.tenant, Key: counted.key}); err != nil {
			return err
		}
	}
	return nil
}

// Done ends a check that says nothing about the credential, for example after a
// server error. It does nothing after Failed or Succeeded.
func (c *Check) Done() { c.end(false) }

func (c *Check) end(changed bool) {
	if c.done {
		return
	}
	c.limiter.mu.Lock()
	for _, g := range c.gates {
		g.inflight--
		if changed {
			g.version++
		}
		close(g.released)
		g.released = make(chan struct{})
	}
	c.limiter.mu.Unlock()
	c.drop()
}

// drop gives the gates back, and forgets those that nobody holds.
func (c *Check) drop() {
	c.done = true
	c.limiter.mu.Lock()
	defer c.limiter.mu.Unlock()
	for i, g := range c.gates {
		if g.refs--; g.refs == 0 {
			delete(c.limiter.gates, c.tenant+"\x00"+string(c.counters[i].key))
		}
	}
}

func (l *Limiter) hold(tenant string, key []byte) *gate {
	l.mu.Lock()
	defer l.mu.Unlock()
	name := tenant + "\x00" + string(key)
	g := l.gates[name]
	if g == nil {
		g = &gate{released: make(chan struct{})}
		l.gates[name] = g
	}
	g.refs++
	return g
}
