// Package password hashes and verifies passwords with argon2id.
package password

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"runtime"
	"strings"
	"sync/atomic"
	"time"

	"golang.org/x/crypto/argon2"
)

// OWASP's recommended argon2id parameters.
const (
	memory  = 19 * 1024 // KiB
	passes  = 2
	threads = 1
	saltLen = 16
	keyLen  = 32

	maxMemory = 1024 * 1024 // KiB; refuses stored hashes that would exhaust the host
	maxPasses = 16
)

var encoding = base64.RawStdEncoding

// MaxConcurrent is the most hashes that run at once in one process. Four hashes
// are 76 MiB, and more than four give little throughput on a small replica but
// raise the peak memory.
const MaxConcurrent = 4

// How long a caller waits for a slot before it is told that Tugra is busy. A
// hash takes about 20 ms, so a wait of seconds means a queue that grows faster
// than it drains, and a longer wait only holds the requests that would be
// served later than their callers would wait.
const (
	// KnownWait is for work of a known account or of an operator.
	KnownWait = 5 * time.Second
	// AnonymousWait is for the checks of logins that are no account (see
	// Anonymous). It is short, so a flood of them fails fast.
	AnonymousWait = 1500 * time.Millisecond
	// RetryAfter is what a caller that was refused is told to wait.
	RetryAfter = 2 * time.Second
)

// ErrBusy is returned when no slot was free in time.
var ErrBusy = errors.New("password: all hash slots are busy")

type anonymousKey struct{}

// Anonymous marks the work of ctx as work for a login that is no known account,
// such as the decoy hash of a sign-in with an unknown login. Such work may use
// all slots but one, so that a flood of it cannot keep the known accounts, and
// the administrators among them, from signing in, and it waits for a slot for
// a shorter time. Work without the mark is of known accounts and operators.
func Anonymous(ctx context.Context) context.Context {
	return context.WithValue(ctx, anonymousKey{}, true)
}

// slotPool hands out the slots of hashes. Every hash holds one slot of all, and
// anonymous work one of anon as well, which has a slot less than all if the
// pool has more than one.
type slotPool struct {
	all, anon      chan struct{}
	known, unknown time.Duration
}

func newSlotPool(slots int, known, anonymous time.Duration) *slotPool {
	return &slotPool{
		all: make(chan struct{}, slots), anon: make(chan struct{}, max(1, slots-1)),
		known: known, unknown: anonymous,
	}
}

// acquire waits for a slot. It returns the function that gives the slot back, or
// ErrBusy after the wait, or the error of ctx.
func (p *slotPool) acquire(ctx context.Context, anonymous bool) (func(), error) {
	wait := p.known
	if anonymous {
		wait = p.unknown
	}
	timer := time.NewTimer(wait)
	defer timer.Stop()
	take := func(c chan struct{}) error {
		select {
		case c <- struct{}{}:
			return nil
		case <-ctx.Done():
			return ctx.Err()
		case <-timer.C:
			return ErrBusy
		}
	}
	if anonymous {
		if err := take(p.anon); err != nil {
			return nil, err
		}
	}
	if err := take(p.all); err != nil {
		if anonymous {
			<-p.anon
		}
		return nil, err
	}
	return func() {
		<-p.all
		if anonymous {
			<-p.anon
		}
	}, nil
}

// Each hash takes 19 MiB and a CPU core, so no more run at once than there are
// cores, and never more than MaxConcurrent whatever the number of cores: the
// memory of a process must not grow with the size of the node (docs/sizing.md).
// Further callers wait for a slot, for a bounded time.
var slots = newSlotPool(concurrency(runtime.GOMAXPROCS(0)), KnownWait, AnonymousWait)

// computed counts the hashes that were computed.
var computed atomic.Int64

// Computed is how many hashes this process has computed since it started.
func Computed() int64 { return computed.Load() }

// typical is the time of a hash lately, in nanoseconds, as a moving average.
var typical atomic.Int64

func init() { typical.Store(int64(20 * time.Millisecond)) }

// Pad waits for about as long as a hash takes, without using a slot or a core.
// A caller uses it to answer a check that it refused to run in the time of one
// that ran.
func Pad(ctx context.Context) {
	timer := time.NewTimer(time.Duration(typical.Load()))
	defer timer.Stop()
	select {
	case <-timer.C:
	case <-ctx.Done():
	}
}

// concurrency returns the number of slots for a machine with cpus CPUs.
func concurrency(cpus int) int {
	return max(1, min(cpus, MaxConcurrent))
}

// derive runs argon2id once a slot is free.
func derive(ctx context.Context, password string, salt []byte, t, m uint32, p uint8) ([]byte, error) {
	anonymous, _ := ctx.Value(anonymousKey{}).(bool)
	release, err := slots.acquire(ctx, anonymous)
	if err != nil {
		return nil, err
	}
	defer release()
	start := time.Now()
	computed.Add(1)
	key := argon2.IDKey([]byte(password), salt, t, m, p, keyLen)
	// A moving average of one eighth, bounded, so that one slow hash on a busy
	// machine does not stretch the time that Pad waits.
	took := min(max(time.Since(start), 5*time.Millisecond), 250*time.Millisecond)
	typical.Store(typical.Load() + (int64(took)-typical.Load())/8)
	return key, nil
}

// Hash returns the argon2id hash of password in PHC string format.
func Hash(ctx context.Context, password string) (string, error) {
	salt := make([]byte, saltLen)
	_, _ = rand.Read(salt) // never fails
	key, err := derive(ctx, password, salt, passes, memory, threads)
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("$argon2id$v=%d$m=%d,t=%d,p=%d$%s$%s",
		argon2.Version, memory, passes, threads, encoding.EncodeToString(salt), encoding.EncodeToString(key)), nil
}

// Verify reports whether password matches hash. It returns an error only when
// ctx ends before the hash could be computed.
func Verify(ctx context.Context, hash, password string) (bool, error) {
	parts := strings.Split(hash, "$")
	if len(parts) != 6 || parts[1] != "argon2id" || parts[2] != fmt.Sprintf("v=%d", argon2.Version) {
		return false, nil
	}
	var m, t uint32
	var p uint8
	if _, err := fmt.Sscanf(parts[3], "m=%d,t=%d,p=%d", &m, &t, &p); err != nil ||
		m > maxMemory || t < 1 || t > maxPasses || p < 1 {
		return false, nil
	}
	salt, errSalt := encoding.DecodeString(parts[4])
	want, errKey := encoding.DecodeString(parts[5])
	if errSalt != nil || errKey != nil || len(want) != keyLen {
		return false, nil
	}
	got, err := derive(ctx, password, salt, t, m, p)
	if err != nil {
		return false, err
	}
	return subtle.ConstantTimeCompare(got, want) == 1, nil
}
