package idp

import (
	"context"
	"crypto/rsa"
	"encoding/json"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/go-jose/go-jose/v4"
)

// Rules of the key cache.
const (
	minKeyTTL     = 5 * time.Minute
	maxKeyTTL     = 24 * time.Hour
	defaultKeyTTL = time.Hour
	refetchGap    = time.Minute    // at most one fetch a minute, for all callers
	staleLimit    = 24 * time.Hour // cached keys are not used longer than this after the fetch
	maxKeys       = 20             // keys kept from one document
	minRSABits    = 2048
)

// keySet is the result of one fetch of the JWKS.
type keySet struct {
	keys map[string]*rsa.PublicKey
	ttl  time.Duration
}

// ttlFromHeader reads the cache lifetime from Cache-Control: max-age, bounded
// to 5 minutes at least and 24 hours at most. "no-cache" and "no-store" take
// the minimum: the keys are still cached, but not for long.
func ttlFromHeader(h http.Header) time.Duration {
	cc := strings.ToLower(h.Get("Cache-Control"))
	if cc == "" {
		return defaultKeyTTL
	}
	ttl := defaultKeyTTL
	for _, d := range strings.Split(cc, ",") {
		d = strings.TrimSpace(d)
		switch {
		case d == "no-store" || d == "no-cache":
			return minKeyTTL
		case strings.HasPrefix(d, "max-age="):
			if n, err := strconv.ParseInt(d[len("max-age="):], 10, 64); err == nil {
				if n > int64(maxKeyTTL/time.Second) {
					n = int64(maxKeyTTL / time.Second)
				}
				if n < 0 {
					n = 0
				}
				ttl = time.Duration(n) * time.Second
			}
		}
	}
	return min(max(ttl, minKeyTTL), maxKeyTTL)
}

// parseJWKS reads the keys of a document. Keys that are not usable are skipped
// (not RSA, under 2048 bits, no kid, another use or algorithm); at most 20 are
// kept. A document without a usable key is an error: the provider is broken
// and nothing may be trusted from it.
func parseJWKS(doc []byte) (keySet, error) {
	var raw struct {
		Keys []json.RawMessage `json:"keys"`
	}
	if err := json.Unmarshal(doc, &raw); err != nil {
		return keySet{}, unavailable("keys document is not valid")
	}
	ks := keySet{keys: map[string]*rsa.PublicKey{}}
	for _, r := range raw.Keys {
		if len(ks.keys) >= maxKeys {
			break
		}
		var k jose.JSONWebKey
		if err := json.Unmarshal(r, &k); err != nil || k.KeyID == "" || !k.Valid() || !k.IsPublic() {
			continue
		}
		pub, ok := k.Key.(*rsa.PublicKey)
		if !ok || pub.N.BitLen() < minRSABits || (k.Use != "" && k.Use != "sig") ||
			(k.Algorithm != "" && k.Algorithm != string(jose.RS256)) {
			continue
		}
		if _, dup := ks.keys[k.KeyID]; !dup {
			ks.keys[k.KeyID] = pub
		}
	}
	if len(ks.keys) == 0 {
		return keySet{}, unavailable("no usable key")
	}
	return ks, nil
}

// jwksCache holds the keys of one provider.
type jwksCache struct {
	fetch func(context.Context) (keySet, error)
	now   func() time.Time

	mu        sync.Mutex
	keys      map[string]*rsa.PublicKey
	fetchedAt time.Time // of the keys held
	expires   time.Time
	lastTry   time.Time // of the last fetch, successful or not
	inflight  *flight
}

type flight struct {
	done chan struct{}
	err  error
}

func newJWKSCache(fetch func(context.Context) (keySet, error), now func() time.Time) *jwksCache {
	return &jwksCache{fetch: fetch, now: now}
}

// key returns the key with the id kid. An unknown kid makes one refetch, at
// most once a minute for everybody, which is how a rotation is followed. When
// the fetch fails, keys that were fetched less than 24 hours ago stay usable.
func (c *jwksCache) key(ctx context.Context, kid string) (*rsa.PublicKey, error) {
	for {
		c.mu.Lock()
		now := c.now()
		k, known := c.keys[kid]
		fresh := c.keys != nil && now.Before(c.expires)
		usable := c.keys != nil && now.Sub(c.fetchedAt) < staleLimit
		if known && fresh {
			c.mu.Unlock()
			return k, nil
		}
		f := c.inflight
		if f == nil && (c.lastTry.IsZero() || now.Sub(c.lastTry) >= refetchGap) {
			f = &flight{done: make(chan struct{})}
			c.inflight, c.lastTry = f, now
			go c.run(f)
		}
		if f != nil { // a fetch is running, ours or another one: wait for it, then look again
			c.mu.Unlock()
			select {
			case <-f.done:
				continue
			case <-ctx.Done():
				return nil, unavailable("waiting for the keys was cut short")
			}
		}
		c.mu.Unlock()
		switch {
		case known && usable: // expired and no fetch allowed yet, or the fetch failed: the old key still counts
			return k, nil
		case fresh: // a complete, fresh set without this kid
			return nil, invalid("unknown key id")
		default:
			return nil, unavailable("keys cannot be fetched")
		}
	}
}

// run fetches with a context of its own, so that a caller that leaves does not
// fail the others that wait for the same fetch.
func (c *jwksCache) run(f *flight) {
	ctx, cancel := context.WithTimeout(context.Background(), requestTimeout)
	defer cancel()
	ks, err := c.fetch(ctx)
	c.mu.Lock()
	if err == nil {
		now := c.now()
		c.keys, c.fetchedAt, c.expires = ks.keys, now, now.Add(ks.ttl)
	}
	f.err = err
	c.inflight = nil
	c.mu.Unlock()
	close(f.done)
}
