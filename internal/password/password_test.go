package password

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"
)

func hash(t *testing.T, p string) string {
	t.Helper()
	h, err := Hash(context.Background(), p)
	if err != nil {
		t.Fatal(err)
	}
	return h
}

func verify(t *testing.T, h, p string) bool {
	t.Helper()
	ok, err := Verify(context.Background(), h, p)
	if err != nil {
		t.Fatal(err)
	}
	return ok
}

func TestHashAndVerify(t *testing.T) {
	h := hash(t, "correct horse battery")
	if !strings.HasPrefix(h, "$argon2id$v=19$m=19456,t=2,p=1$") {
		t.Fatalf("hash = %q", h)
	}
	if h == hash(t, "correct horse battery") {
		t.Error("two hashes of one password are equal, so there is no salt")
	}
	if !verify(t, h, "correct horse battery") {
		t.Error("right password rejected")
	}
	for name, c := range map[string]struct{ hash, password string }{
		"wrong password": {h, "correct horse batterY"},
		"empty hash":     {"", ""},
		"garbage":        {"$argon2id$v=19$m=x$a$b", "p"},
		"empty key":      {h[:strings.LastIndex(h, "$")+1], "correct horse battery"},
		"zero cost":      {"$argon2id$v=19$m=19456,t=0,p=0$c2FsdHNhbHQ$aGFzaA", "p"},
	} {
		if verify(t, c.hash, c.password) {
			t.Errorf("%s accepted", name)
		}
	}
}

func TestHashingIsBounded(t *testing.T) {
	for range cap(slots.all) {
		slots.all <- struct{}{}
	}
	defer func() {
		for range cap(slots.all) {
			<-slots.all
		}
	}()
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	if _, err := Hash(ctx, "a password"); !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("Hash with no free slot: err = %v", err)
	}
	if ok, err := Verify(ctx, "$argon2id$v=19$m=19456,t=2,p=1$c2FsdHNhbHQ$"+strings.Repeat("A", 43), "p"); ok || !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("Verify with no free slot: %v, %v", ok, err)
	}
}

func TestConcurrency(t *testing.T) {
	for cpus, want := range map[int]int{0: 1, 1: 1, 2: 2, 4: 4, 5: MaxConcurrent, 16: MaxConcurrent, 256: MaxConcurrent} {
		if got := concurrency(cpus); got != want {
			t.Errorf("concurrency(%d) = %d, want %d", cpus, got, want)
		}
	}
	if cap(slots.all) > MaxConcurrent {
		t.Errorf("%d slots, more than %d", cap(slots.all), MaxConcurrent)
	}
}

// With every slot taken, a caller waits and ends with its context, and the
// hash cost is the same as before.
func TestSlotsBoundAndRelease(t *testing.T) {
	for range cap(slots.all) {
		slots.all <- struct{}{}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	if _, err := Hash(ctx, "x"); !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("Hash with no free slot: err = %v, want a deadline error", err)
	}
	for range cap(slots.all) {
		<-slots.all
	}
	if h := hash(t, "x"); !strings.HasPrefix(h, "$argon2id$v=19$m=19456,t=2,p=1$") {
		t.Errorf("cost changed: %q", h)
	}
}

func TestAnonymousWorkLeavesASlotForKnownWork(t *testing.T) {
	pool := newSlotPool(4, time.Second, 50*time.Millisecond)
	ctx := context.Background()
	var releases []func()
	for range 3 {
		release, err := pool.acquire(ctx, true)
		if err != nil {
			t.Fatal(err)
		}
		releases = append(releases, release)
	}
	// The fourth anonymous caller is refused, quickly, although a slot is free.
	start := time.Now()
	if _, err := pool.acquire(ctx, true); !errors.Is(err, ErrBusy) || time.Since(start) > time.Second {
		t.Fatalf("a fourth anonymous caller: %v after %s", err, time.Since(start))
	}
	// Known work gets the slot that is left, and no more than that.
	release, err := pool.acquire(ctx, false)
	if err != nil {
		t.Fatalf("known work with a slot reserved: %v", err)
	}
	if _, err := pool.acquire(ctx, false); !errors.Is(err, ErrBusy) {
		t.Fatalf("known work with no slot: %v", err)
	}
	release()
	for _, r := range releases {
		r()
	}
	// Everything is given back.
	if len(pool.all) != 0 || len(pool.anon) != 0 {
		t.Errorf("slots held: %d, %d", len(pool.all), len(pool.anon))
	}
}

func TestWaitIsBoundedAndTheRefusalGivesNothingBack(t *testing.T) {
	pool := newSlotPool(2, 40*time.Millisecond, 10*time.Millisecond)
	ctx := context.Background()
	a, _ := pool.acquire(ctx, false)
	b, _ := pool.acquire(ctx, false)
	start := time.Now()
	if _, err := pool.acquire(ctx, true); !errors.Is(err, ErrBusy) {
		t.Fatalf("anonymous: %v", err)
	}
	if time.Since(start) > 35*time.Millisecond {
		t.Errorf("the anonymous wait took %s", time.Since(start))
	}
	if _, err := pool.acquire(ctx, false); !errors.Is(err, ErrBusy) {
		t.Fatalf("known: %v", err)
	}
	a()
	b()
	if len(pool.all) != 0 || len(pool.anon) != 0 {
		t.Errorf("slots held after refusals: %d, %d", len(pool.all), len(pool.anon))
	}
}

// With one slot the pool cannot reserve any, and anonymous work still runs.
func TestOneSlotStillServesAnonymousWork(t *testing.T) {
	pool := newSlotPool(1, time.Second, time.Second)
	release, err := pool.acquire(context.Background(), true)
	if err != nil {
		t.Fatal(err)
	}
	release()
}

func TestPadWaitsAboutOneHashAndStopsWithItsContext(t *testing.T) {
	start := time.Now()
	Pad(context.Background())
	if d := time.Since(start); d < 4*time.Millisecond || d > 300*time.Millisecond {
		t.Errorf("Pad took %s", d)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	start = time.Now()
	Pad(ctx)
	if time.Since(start) > 4*time.Millisecond {
		t.Error("Pad ignores its context")
	}
}

func TestAnonymousContextIsUsedByTheHash(t *testing.T) {
	// Hold all but... the anonymous cap: three of four slots in anon.
	for range cap(slots.anon) {
		slots.anon <- struct{}{}
	}
	defer func() {
		for range cap(slots.anon) {
			<-slots.anon
		}
	}()
	ctx, cancel := context.WithTimeout(Anonymous(context.Background()), 30*time.Millisecond)
	defer cancel()
	if _, err := Hash(ctx, "x"); err == nil {
		t.Error("anonymous work got a slot beyond its share")
	}
	if h, err := Hash(context.Background(), "x"); err != nil || h == "" {
		t.Errorf("known work: %v", err)
	}
}
