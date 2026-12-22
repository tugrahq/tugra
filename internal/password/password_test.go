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
	for range cap(slots) {
		slots <- struct{}{}
	}
	defer func() {
		for range cap(slots) {
			<-slots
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
	if cap(slots) > MaxConcurrent {
		t.Errorf("%d slots, more than %d", cap(slots), MaxConcurrent)
	}
}

// With every slot taken, a caller waits and ends with its context, and the
// hash cost is the same as before.
func TestSlotsBoundAndRelease(t *testing.T) {
	for range cap(slots) {
		slots <- struct{}{}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	if _, err := Hash(ctx, "x"); !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("Hash with no free slot: err = %v, want a deadline error", err)
	}
	for range cap(slots) {
		<-slots
	}
	if h := hash(t, "x"); !strings.HasPrefix(h, "$argon2id$v=19$m=19456,t=2,p=1$") {
		t.Errorf("cost changed: %q", h)
	}
}
