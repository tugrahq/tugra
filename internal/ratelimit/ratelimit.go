// Package ratelimit limits sign-in attempts per account and per IP address.
// The counters are in PostgreSQL, so all replicas share them.
package ratelimit

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"fmt"
	"net/netip"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/tugrahq/tugra/internal/db/dbgen"
	"github.com/tugrahq/tugra/internal/identity"
)

const (
	// window is how long attempts are counted together.
	window = 15 * time.Minute
	// lockout is how long a key is refused after it went over its limit.
	lockout = 15 * time.Minute
	// An account allows this many attempts in a window, and an IP address more,
	// because many users can share one.
	maxPerAccount = 5
	maxPerIP      = 20
)

// LimitedError reports that a limit is reached.
type LimitedError struct {
	// RetryAfter is when the next attempt can succeed.
	RetryAfter time.Duration
}

func (e *LimitedError) Error() string {
	return fmt.Sprintf("too many attempts, retry in %s", e.RetryAfter)
}

// Limiter counts attempts.
type Limiter struct {
	pool   *pgxpool.Pool
	secret []byte
}

// New returns a Limiter that keeps its counters in pool. The keys of the
// counters are HMACs under secret, so the table cannot be reversed to logins or
// addresses without it.
func New(pool *pgxpool.Pool, secret []byte) *Limiter {
	return &Limiter{pool: pool, secret: secret}
}

// Attempt is one counted attempt that was allowed.
type Attempt struct {
	limiter *Limiter
	tenant  string
	account []byte
	ip      []byte // nil without an address
}

// Begin counts an attempt to sign in as login in tenant from ip, which may be
// invalid if it is not known. It returns a *LimitedError if the account or the
// address is over its limit. The attempt is counted before it is checked, so
// attempts made at the same moment cannot all pass.
func (l *Limiter) Begin(ctx context.Context, tenant, login string, ip netip.Addr) (*Attempt, error) {
	a := &Attempt{limiter: l, tenant: tenant, account: l.key("account", identity.Normalize(login))}
	if ip.IsValid() {
		a.ip = l.key("ip", prefix(ip))
	}
	var retry int32
	err := pgx.BeginFunc(ctx, l.pool, func(tx pgx.Tx) error {
		q := dbgen.New(tx)
		// One order everywhere, so that concurrent attempts cannot deadlock.
		for _, c := range []struct {
			key []byte
			max int32
		}{{a.account, maxPerAccount}, {a.ip, maxPerIP}} {
			if c.key == nil {
				continue
			}
			seconds, err := q.RegisterAttempt(ctx, dbgen.RegisterAttemptParams{
				TenantID: tenant, Key: c.key, WindowSeconds: window.Seconds(), MaxAttempts: c.max, LockoutSeconds: lockout.Seconds(),
			})
			if err != nil {
				return err
			}
			retry = max(retry, seconds)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	if retry > 0 {
		return nil, &LimitedError{RetryAfter: time.Duration(retry) * time.Second}
	}
	return a, nil
}

// Succeeded tells that the attempt used the right password. The account starts
// over, and the address gets its attempt back, so that many users behind one
// address do not use up its limit.
func (a *Attempt) Succeeded(ctx context.Context) error {
	return pgx.BeginFunc(ctx, a.limiter.pool, func(tx pgx.Tx) error {
		q := dbgen.New(tx)
		if err := q.ClearAttempts(ctx, dbgen.ClearAttemptsParams{TenantID: a.tenant, Key: a.account}); err != nil {
			return err
		}
		if a.ip == nil {
			return nil
		}
		return q.RefundAttempt(ctx, dbgen.RefundAttemptParams{TenantID: a.tenant, Key: a.ip})
	})
}

// Purge deletes counters that no longer count.
func Purge(ctx context.Context, pool *pgxpool.Pool) error {
	_, err := dbgen.New(pool).PurgeRateLimits(ctx, window.Seconds())
	return err
}

// prefix returns the address as it is counted: an IPv6 address stands for its
// /64, which one subscriber controls.
func prefix(ip netip.Addr) string {
	ip = ip.Unmap().WithZone("")
	if ip.Is4() {
		return ip.String()
	}
	return netip.PrefixFrom(ip, 64).Masked().String()
}

// key maps what is counted to a keyed hash, so that the table holds no personal
// data and no unsalted hash of it.
func (l *Limiter) key(kind, value string) []byte {
	mac := hmac.New(sha256.New, l.secret)
	mac.Write([]byte(kind + "\x00" + value))
	return mac.Sum(nil)
}
