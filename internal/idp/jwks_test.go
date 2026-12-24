package idp

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
)

type clock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *clock) now() time.Time { c.mu.Lock(); defer c.mu.Unlock(); return c.t }
func (c *clock) add(d time.Duration) {
	c.mu.Lock()
	c.t = c.t.Add(d)
	c.mu.Unlock()
}

func newClock() *clock { return &clock{t: time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC)} }

var testKeys = func() []*rsa.PublicKey {
	var out []*rsa.PublicKey
	for range 3 {
		k, err := rsa.GenerateKey(rand.Reader, 2048)
		if err != nil {
			panic(err)
		}
		out = append(out, &k.PublicKey)
	}
	return out
}()

// source is a JWKS endpoint that tests control.
type source struct {
	mu      sync.Mutex
	kids    []string
	ttl     time.Duration
	fail    bool
	fetches atomic.Int32
	delay   time.Duration
}

func (s *source) fetch(ctx context.Context) (keySet, error) {
	s.fetches.Add(1)
	if s.delay > 0 {
		select {
		case <-time.After(s.delay):
		case <-ctx.Done():
			return keySet{}, ctx.Err()
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.fail {
		return keySet{}, fmt.Errorf("%w: boom", ErrUnavailable)
	}
	ks := keySet{keys: map[string]crypto.PublicKey{}, ttl: s.ttl}
	for i, kid := range s.kids {
		ks.keys[kid] = testKeys[i%len(testKeys)]
	}
	return ks, nil
}

func (s *source) set(fail bool, kids ...string) {
	s.mu.Lock()
	s.fail, s.kids = fail, kids
	s.mu.Unlock()
}

func newTestCache(s *source, c *clock) *jwksCache { return newJWKSCache(s.fetch, c.now) }

func TestCacheServesKnownKeysWithoutFetching(t *testing.T) {
	c, s := newClock(), &source{kids: []string{"a", "b"}, ttl: time.Hour}
	cache := newTestCache(s, c)
	for range 5 {
		if _, err := cache.key(context.Background(), "a"); err != nil {
			t.Fatal(err)
		}
	}
	if n := s.fetches.Load(); n != 1 {
		t.Fatalf("fetches = %d", n)
	}
	c.add(59 * time.Minute)
	if _, err := cache.key(context.Background(), "b"); err != nil || s.fetches.Load() != 1 {
		t.Fatalf("err = %v, fetches = %d", err, s.fetches.Load())
	}
	c.add(2 * time.Minute) // past the lifetime: fetch again
	if _, err := cache.key(context.Background(), "b"); err != nil || s.fetches.Load() != 2 {
		t.Fatalf("err = %v, fetches = %d", err, s.fetches.Load())
	}
}

func TestUnknownKidRefetchesAtMostOncePerMinute(t *testing.T) {
	c, s := newClock(), &source{kids: []string{"a"}, ttl: time.Hour}
	cache := newTestCache(s, c)
	if _, err := cache.key(context.Background(), "a"); err != nil {
		t.Fatal(err)
	}
	c.add(2 * time.Minute)
	for range 10 {
		if _, err := cache.key(context.Background(), "zzz"); !errors.Is(err, ErrInvalidToken) {
			t.Fatalf("err = %v", err)
		}
	}
	if n := s.fetches.Load(); n != 2 { // the first load, and one refetch for ten unknown kids
		t.Fatalf("fetches = %d", n)
	}
	c.add(30 * time.Second)
	_, _ = cache.key(context.Background(), "zzz")
	if n := s.fetches.Load(); n != 2 {
		t.Fatalf("refetched within a minute: %d", n)
	}
	c.add(31 * time.Second)
	_, _ = cache.key(context.Background(), "zzz")
	if n := s.fetches.Load(); n != 3 {
		t.Fatalf("fetches = %d", n)
	}
}

func TestRotationIsFollowed(t *testing.T) {
	c, s := newClock(), &source{kids: []string{"old"}, ttl: time.Hour}
	cache := newTestCache(s, c)
	if _, err := cache.key(context.Background(), "old"); err != nil {
		t.Fatal(err)
	}
	s.set(false, "new")
	c.add(2 * time.Minute)
	if _, err := cache.key(context.Background(), "new"); err != nil {
		t.Fatalf("new key: %v", err)
	}
	if _, err := cache.key(context.Background(), "old"); !errors.Is(err, ErrInvalidToken) {
		t.Fatalf("retired key must be gone: %v", err)
	}
}

func TestFailedRefetchKeepsCachedKeysForADay(t *testing.T) {
	c, s := newClock(), &source{kids: []string{"a"}, ttl: 5 * time.Minute}
	cache := newTestCache(s, c)
	if _, err := cache.key(context.Background(), "a"); err != nil {
		t.Fatal(err)
	}
	s.set(true)
	c.add(10 * time.Minute) // expired, the endpoint is down
	if _, err := cache.key(context.Background(), "a"); err != nil {
		t.Fatalf("stale key must still work: %v", err)
	}
	if _, err := cache.key(context.Background(), "other"); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("unknown key while down: %v", err)
	}
	c.add(23 * time.Hour)
	if _, err := cache.key(context.Background(), "a"); err != nil {
		t.Fatalf("23 hours: %v", err)
	}
	c.add(2 * time.Hour) // more than 24 h since the keys were fetched
	if _, err := cache.key(context.Background(), "a"); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("keys older than a day must not be used: %v", err)
	}
}

func TestFailedFirstLoadIsRetriedAfterAMinuteOnly(t *testing.T) {
	c, s := newClock(), &source{kids: []string{"a"}, ttl: time.Hour, fail: true}
	cache := newTestCache(s, c)
	for range 5 {
		if _, err := cache.key(context.Background(), "a"); !errors.Is(err, ErrUnavailable) {
			t.Fatalf("err = %v", err)
		}
	}
	if n := s.fetches.Load(); n != 1 {
		t.Fatalf("fetches = %d", n)
	}
	s.set(false, "a")
	c.add(61 * time.Second)
	if _, err := cache.key(context.Background(), "a"); err != nil {
		t.Fatal(err)
	}
}

func TestConcurrentUnknownKidsShareOneFetch(t *testing.T) {
	c, s := newClock(), &source{kids: []string{"a"}, ttl: time.Hour, delay: 50 * time.Millisecond}
	cache := newTestCache(s, c)
	var wg sync.WaitGroup
	for i := range 64 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			kid := "a"
			if i%2 == 0 {
				kid = fmt.Sprintf("unknown-%d", i)
			}
			_, _ = cache.key(context.Background(), kid)
		}()
	}
	wg.Wait()
	if n := s.fetches.Load(); n != 1 {
		t.Fatalf("fetches = %d, want 1", n)
	}
}

func TestWaiterGivesUpWithItsContext(t *testing.T) {
	c, s := newClock(), &source{kids: []string{"a"}, ttl: time.Hour, delay: 2 * time.Second}
	cache := newTestCache(s, c)
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	if _, err := cache.key(ctx, "a"); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("err = %v", err)
	}
}

func TestTTLFromCacheControl(t *testing.T) {
	for in, want := range map[string]time.Duration{
		"":                                   time.Hour,
		"public, max-age=3600":               time.Hour,
		"max-age=1":                          5 * time.Minute,
		"max-age=0":                          5 * time.Minute,
		"max-age=999999999":                  24 * time.Hour,
		"no-store":                           5 * time.Minute,
		"no-cache, max-age=7200":             5 * time.Minute,
		"max-age=abc":                        time.Hour,
		"public, max-age=-5":                 5 * time.Minute,
		"MAX-AGE=600":                        10 * time.Minute,
		"s-maxage=100, max-age=1800, public": 30 * time.Minute,
	} {
		h := http.Header{}
		if in != "" {
			h.Set("Cache-Control", in)
		}
		if got := ttlFromHeader(h); got != want {
			t.Errorf("%q: %v, want %v", in, got, want)
		}
	}
}

func jwk(t *testing.T, kid string, pub any) json.RawMessage {
	t.Helper()
	b, err := json.Marshal(jose.JSONWebKey{Key: pub, KeyID: kid, Use: "sig", Algorithm: "RS256"})
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestParseJWKS(t *testing.T) {
	small, _ := rsa.GenerateKey(rand.Reader, 1024)
	ec, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	enc := func() json.RawMessage {
		var m map[string]any
		_ = json.Unmarshal(jwk(t, "enc", testKeys[0]), &m)
		m["use"] = "enc"
		b, _ := json.Marshal(m)
		return b
	}()
	other := func() json.RawMessage {
		var m map[string]any
		_ = json.Unmarshal(jwk(t, "es", testKeys[0]), &m)
		m["alg"] = "RS512"
		b, _ := json.Marshal(m)
		return b
	}()
	doc, _ := json.Marshal(map[string]any{"keys": []json.RawMessage{
		jwk(t, "good", testKeys[0]), jwk(t, "small", &small.PublicKey), jwk(t, "ec", &ec.PublicKey),
		enc, other, json.RawMessage(`{"kty":"RSA"}`), json.RawMessage(`"junk"`), jwk(t, "", testKeys[1]),
	}})
	ks, err := parseJWKS(doc)
	if err != nil {
		t.Fatal(err)
	}
	if len(ks.keys) != 1 || ks.keys["good"] == nil {
		t.Fatalf("keys = %v", ks.keys)
	}
}

func TestParseJWKSKeepsAtMost20Keys(t *testing.T) {
	var keys []json.RawMessage
	for i := range 30 {
		keys = append(keys, jwk(t, fmt.Sprintf("k%02d", i), testKeys[i%3]))
	}
	doc, _ := json.Marshal(map[string]any{"keys": keys})
	ks, err := parseJWKS(doc)
	if err != nil || len(ks.keys) != 20 || ks.keys["k00"] == nil || ks.keys["k20"] != nil {
		t.Fatalf("keys = %d, err = %v", len(ks.keys), err)
	}
}

func TestParseJWKSErrors(t *testing.T) {
	for _, in := range []string{``, `{`, `[]`, `{"keys":[]}`, `{"keys":"x"}`, `{"keys":[{"kty":"oct","k":"AAAA","kid":"x"}]}`} {
		if _, err := parseJWKS([]byte(in)); !errors.Is(err, ErrUnavailable) {
			t.Errorf("%q: %v", in, err)
		}
	}
}
